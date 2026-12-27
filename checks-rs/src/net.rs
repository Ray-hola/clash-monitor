use reqwest::{redirect::Policy, Client, Proxy};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    env,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

pub type Result<T> = std::result::Result<T, String>;
pub const UPSTREAM: u16 = 7893;
pub const MANAGED_UPSTREAM: u16 = 17893;
pub const APP_SCOPE: &str = "app-only";

pub fn gateway_port_allowed(port: u16) -> bool {
    port != 0 && port != UPSTREAM && port != MANAGED_UPSTREAM
}
pub const BODY_LIMIT: usize = 262144;

pub fn home() -> Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("无法确定用户目录".into())
}
pub fn support() -> Result<PathBuf> {
    Ok(home()?.join("Library/Application Support/ClashForClaude"))
}
pub fn client(port: u16) -> Result<Client> {
    let (connect, total) = if port == MANAGED_UPSTREAM {
        (6, 10)
    } else {
        (2, 5)
    };
    client_with_timeouts(port, connect, total)
}
pub fn verification_client(port: u16) -> Result<Client> {
    if port == MANAGED_UPSTREAM {
        return client(port);
    }
    client_with_timeouts(port, 4, 8)
}
// Fresh resolver names cannot benefit from a previous DNS or TLS connection.
// Do not change the time budget for VPN admission, health or latency tests.
pub fn resolver_client(port: u16) -> Result<Client> {
    if !gateway_port_allowed(port) {
        return Err("DNS 采样仅允许通过应用网关".into());
    }
    client_with_timeouts(port, 6, 8)
}
// Per-request caps in health.rs retain the shorter ordinary probe timeout.
pub fn health_client(port: u16) -> Result<Client> {
    client_with_timeouts(port, 6, if port == MANAGED_UPSTREAM { 8 } else { 7 })
}
fn client_with_timeouts(port: u16, connect: u64, total: u64) -> Result<Client> {
    if port == 0 {
        return Err("无效网关端口".into());
    }
    let proxy = Proxy::all(format!("http://127.0.0.1:{port}"))
        .map_err(|_| "代理配置失败")?
        .no_proxy(None);
    Client::builder()
        .no_proxy()
        .proxy(proxy)
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(connect))
        .timeout(Duration::from_secs(total))
        .pool_idle_timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| "无法初始化 TLS 客户端".into())
}
pub async fn text(client: &Client, url: &str, limit: usize) -> Result<(u16, String)> {
    text_response(client.get(url), limit).await
}
pub async fn text_response(
    request: reqwest::RequestBuilder,
    limit: usize,
) -> Result<(u16, String)> {
    let mut response = request.send().await.map_err(|_| "HTTPS 连接失败或超时")?;
    let status = response.status().as_u16();
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "响应读取失败")? {
        if data.len() + chunk.len() > limit {
            return Err("响应超过大小上限".into());
        }
        data.extend_from_slice(&chunk);
    }
    Ok((status, String::from_utf8_lossy(&data).into_owned()))
}
pub async fn probe(client: &Client, url: &str, body: bool) -> Value {
    let start = Instant::now();
    let duration = Duration::from_secs(if body { 8 } else { 6 });
    let request = async {
        let mut response = client
            .get(url)
            .timeout(duration)
            .send()
            .await
            .map_err(|_| ())?;
        let status = response.status().as_u16();
        let mut data = Vec::new();
        let mut total = 0usize;
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            // Drain latency responses as well, without keeping favicon bytes.
            total += chunk.len();
            if total > BODY_LIMIT {
                return Err(());
            }
            if body {
                data.extend_from_slice(&chunk);
            }
        }
        Ok::<_, ()>((status, String::from_utf8_lossy(&data).into_owned()))
    };
    match timeout(duration, request).await {
        Ok(Ok((status, body))) => {
            json!({"ok":true,"status":status,"ms":start.elapsed().as_millis(),"text":body,"error":""})
        }
        _ => {
            json!({"ok":false,"status":0,"ms":start.elapsed().as_millis(),"text":"","error":"连接、TLS 校验失败或超时"})
        }
    }
}
pub async fn command(program: &str, args: &[&str], millis: u64) -> Result<String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    for (key, _) in env::vars_os() {
        if key.to_string_lossy().to_lowercase().ends_with("_proxy") {
            command.env_remove(key);
        }
    }
    let mut child = command.spawn().map_err(|_| "无法执行系统只读检查")?;
    let mut stdout = child.stdout.take().ok_or("无检查输出")?;
    let operation = async {
        let mut data = Vec::new();
        (&mut stdout)
            .take(262145)
            .read_to_end(&mut data)
            .await
            .map_err(|_| "检查读取失败")?;
        if data.len() > 262144 {
            return Err("检查输出过大".into());
        }
        if !child.wait().await.map_err(|_| "检查进程异常")?.success() {
            return Err("系统检查失败".into());
        }
        Ok(String::from_utf8_lossy(&data).into_owned())
    };
    match timeout(Duration::from_millis(millis), operation).await {
        Ok(value) => value,
        Err(_) => {
            let _ = child.kill().await;
            Err("系统检查超时".into())
        }
    }
}
pub fn interface(output: &str) -> Result<String> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:").map(str::trim))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or("无法确认路由接口".into())
}
pub async fn route(destination: &str) -> Result<String> {
    interface(&command("/sbin/route", &["-n", "get", destination], 2000).await?)
}
pub fn managed_root() -> Option<PathBuf> {
    let uid = unsafe { libc::getuid() };
    let path = PathBuf::from(format!("/var/run/clash-chromium-{uid}"));
    (env::var_os("CFC_REQUIRE_MANAGED").is_some_and(|value| value == "1") || path.is_dir())
        .then_some(path)
}
async fn controller(path: &str) -> Result<Value> {
    let uid = unsafe { libc::getuid() };
    let primary = PathBuf::from(format!(
        "/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"
    ));
    let fallback = env::temp_dir().join("verge-mihomo.sock");
    let socket = if let Some(root) = managed_root() {
        root.join("control.sock")
    } else if primary.exists() {
        primary
    } else {
        fallback
    };
    if !socket.exists() {
        return Err("无法连接 Clash 控制器".into());
    }
    let client = Client::builder()
        .no_proxy()
        .unix_socket(socket)
        .timeout(Duration::from_millis(800))
        .build()
        .map_err(|_| "控制器客户端失败")?;
    let (status, text) = text(&client, &format!("http://localhost{path}"), 1048576).await?;
    if status != 200 {
        return Err("Clash 控制器响应异常".into());
    }
    serde_json::from_str(&text).map_err(|_| "Clash 控制器数据无效".into())
}
pub fn tun_device(config: &Value) -> Result<String> {
    let tun = &config["tun"];
    let device = tun["device"].as_str().ok_or("缺少 TUN 设备")?;
    let suffix = device.strip_prefix("utun").ok_or("无效 TUN 设备")?;
    if suffix.is_empty()
        || !suffix.bytes().all(|b| b.is_ascii_digit())
        || tun["enable"] != true
        || tun["auto-route"] != true
    {
        return Err("Clash TUN 未启用或自动路由未生效".into());
    }
    Ok(device.into())
}
pub fn validate_device(config: &Value, device: &str, output: &str) -> Result<()> {
    let first = output.lines().next().unwrap_or("");
    let flags = first
        .split('<')
        .nth(1)
        .and_then(|s| s.split('>').next())
        .unwrap_or("");
    if !first.starts_with(&format!("{device}:"))
        || !flags.split(',').any(|s| s == "UP")
        || !flags.split(',').any(|s| s == "RUNNING")
    {
        return Err("TUN 网卡未就绪".into());
    }
    let addresses = ["inet4-address", "inet6-address"]
        .iter()
        .flat_map(|key| config["tun"][key].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .filter_map(|s| s.split('/').next())
        .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
        .collect::<Vec<_>>();
    let found = output.lines().any(|line| {
        let mut fields = line.split_whitespace();
        if !matches!(fields.next(), Some("inet" | "inet6")) {
            return false;
        }
        fields
            .next()
            .and_then(|s| s.split('%').next())
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| addresses.contains(&ip))
    });
    if !found {
        return Err("TUN 设备地址不匹配".into());
    }
    Ok(())
}
pub async fn inspect_tun() -> Result<String> {
    let config = controller("/configs").await?;
    let device = tun_device(&config)?;
    let output = command("/sbin/ifconfig", &[&device], 500).await?;
    validate_device(&config, &device, &output)?;
    if route("1.1.1.1").await? != device {
        return Err("TUN 实际路由未生效".into());
    }
    Ok(device)
}
pub async fn inspect_protection() -> Result<String> {
    if let Some(root) = managed_root() {
        let config = controller("/configs").await?;
        let fresh = std::fs::metadata(root.join("generation"))
            .and_then(|data| data.modified())
            .ok()
            .and_then(|stamp| stamp.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(3));
        let healthy = !root.join("filter-error").exists()
            && fresh
            && config["mode"] == "global"
            && config["tun"]["enable"] == false;
        return if healthy {
            Ok(APP_SCOPE.into())
        } else {
            Err("应用防火墙或内置 GLOBAL 代理未通过确认".into())
        };
    }
    inspect_tun().await
}
pub fn validate_entry(listeners: &Value, proxies: &Value) -> Result<()> {
    validate_entry_for_port(listeners, proxies, UPSTREAM)
}
fn validate_entry_for_port(listeners: &Value, proxies: &Value, port: u16) -> Result<()> {
    let entries = listeners
        .as_array()
        .ok_or("缺少专用监听配置")?
        .iter()
        .filter(|p| p["port"] == port)
        .collect::<Vec<_>>();
    if entries.len() != 1 {
        return Err("缺少唯一的代理专用入口".into());
    }
    let entry = entries[0];
    if entry["listen"] != "127.0.0.1" || entry["type"] != "mixed" {
        return Err("专用入口未固定回环 mixed 监听".into());
    }
    let mut trail = HashSet::new();
    visit(
        entry["proxy"].as_str().ok_or("专用入口缺少代理组")?,
        proxies,
        &mut trail,
        &mut HashMap::new(),
    )
    .map(|_| ())
}
fn visit(
    name: &str,
    proxies: &Value,
    trail: &mut HashSet<String>,
    verified: &mut HashMap<String, usize>,
) -> Result<usize> {
    if trail.len() >= 32
        || matches!(
            name.to_ascii_uppercase().as_str(),
            "DIRECT" | "GLOBAL" | "PASS" | "COMPATIBLE" | "REJECT" | "REJECT-DROP"
        )
        || trail.contains(name)
    {
        return Err("专用入口存在直连、循环或无效代理路径".into());
    }
    if let Some(&height) = verified.get(name) {
        return if trail.len() + height <= 32 {
            Ok(height)
        } else {
            Err("专用入口存在过深的代理路径".into())
        };
    }
    trail.insert(name.into());
    let mut height = 1;
    let node = &proxies[name];
    let kind = node["type"].as_str().unwrap_or("").to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "selector" | "fallback" | "urltest" | "loadbalance"
    ) {
        let members = node["all"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or("代理组不完整")?;
        if !members.contains(&node["now"]) {
            return Err("代理组当前选择无效".into());
        }
        for member in members {
            height = height.max(1 + visit(
                member.as_str().ok_or("代理成员无效")?, proxies, trail, verified,
            )?);
        }
    } else if !matches!(
        kind.as_str(),
        "vless"
            | "vmess"
            | "shadowsocks"
            | "shadowsocksr"
            | "trojan"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "wireguard"
            | "ssh"
            | "socks5"
            | "http"
    ) {
        return Err("包含未知或非代理节点".into());
    }
    if !node["dialer-proxy"].is_null() {
        let dialer = node["dialer-proxy"].as_str().ok_or("上游代理无效")?;
        if !dialer.is_empty() {
            height = height.max(1 + visit(dialer, proxies, trail, verified)?);
        }
    }
    trail.remove(name);
    verified.insert(name.into(), height);
    Ok(height)
}
pub async fn inspect_entry() -> Result<()> {
    let managed = managed_root();
    let file = if let Some(root) = &managed {
        root.join("listeners.json")
    } else {
        home()?.join(
            "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
        )
    };
    let snapshot = crate::listeners::load(&file, managed.is_some())?;
    let runtime = controller("/proxies").await?;
    if managed_root() != managed {
        return Err("检测期间代理内核发生变化".into());
    }
    if managed.is_some() {
        validate_entry_for_port(&snapshot.entries, &runtime["proxies"], MANAGED_UPSTREAM)?;
    } else {
        validate_entry(&snapshot.entries, &runtime["proxies"])?;
    }
    snapshot.verify(&file)
}
pub fn saved_port() -> Result<u16> {
    let value: Value = serde_json::from_slice(
        &std::fs::read(support()?.join("gateway.json")).map_err(|_| "尚未保存网关端口")?,
    )
    .map_err(|_| "端口记录无效")?;
    let port = value["port"]
        .as_u64()
        .filter(|p| *p > 0 && *p <= 65535)
        .ok_or("无效网关端口")?;
    if value["version"] != 1 {
        return Err("端口记录版本无效".into());
    }
    Ok(port as u16)
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    #[test]
    fn dialer_chain_is_part_of_entry_validation() {
        let listeners = json!([{"port":7893,"listen":"127.0.0.1","type":"mixed","proxy":"first"}]);
        let mut proxies = json!({"first":{"type":"Vless","dialer-proxy":"second"},
                                 "second":{"type":"Vless"}});
        validate_entry(&listeners, &proxies).unwrap();
        for invalid in ["DIRECT", "first", "missing"] {
            proxies["second"]["dialer-proxy"] = json!(invalid);
            assert!(validate_entry(&listeners, &proxies).is_err());
        }
    }

    #[tokio::test]
    async fn normal_proxy_delay_beyond_old_limit_is_measured() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            socket.read(&mut bytes).await.unwrap();
            tokio::time::sleep(Duration::from_millis(2800)).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let result = probe(
            &client(port).unwrap(),
            "http://test.invalid/favicon.ico",
            false,
        )
        .await;
        assert_eq!(result["ok"], true);
        assert!(result["ms"].as_u64().unwrap() >= 2800);
        peer.await.unwrap();
    }
    #[test]
    fn tun_requires_real_enabled_device_and_matching_address() {
        let mut config = json!({"tun":{"enable":true,"auto-route":true,"device":"utun4","inet4-address":["198.18.0.1/30"]}});
        assert_eq!(tun_device(&config).unwrap(), "utun4");
        assert!(validate_device(&config,"utun4","utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST>\n\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc").is_ok());
        for output in [
            "utun4: flags=1<UP>\n inet 198.18.0.1",
            "utun5: flags=1<UP,RUNNING>\n inet 198.18.0.1",
            "utun4: flags=1<UP,RUNNING>\n inet 192.168.1.1",
        ] {
            assert!(validate_device(&config, "utun4", output).is_err());
        }
        config["tun"]["enable"] = json!(false);
        assert!(tun_device(&config).is_err());
    }
    #[test]
    fn entry_rejects_direct_members_cycles_and_unknown_nodes() {
        let listeners = json!([{"port":7893,"listen":"127.0.0.1","type":"mixed","proxy":"secure"}]);
        let proxies = json!({"secure":{"type":"Selector","now":"node","all":["node"]},"node":{"type":"Trojan"}});
        assert!(validate_entry(&listeners, &proxies).is_ok());
        let mut bad = proxies.clone();
        bad["secure"]["all"] = json!(["node", "DIRECT"]);
        assert!(validate_entry(&listeners, &bad).is_err());
        bad = proxies.clone();
        bad["secure"]["all"] = json!(["secure"]);
        bad["secure"]["now"] = json!("secure");
        assert!(validate_entry(&listeners, &bad).is_err());
        bad = proxies.clone();
        bad["node"]["type"] = json!("unknown");
        assert!(validate_entry(&listeners, &bad).is_err());
        let mut exposed = listeners.clone();
        exposed[0]["listen"] = json!("0.0.0.0");
        assert!(validate_entry(&exposed, &proxies).is_err());
    }
    #[test]
    fn shared_groups_preserve_cycle_and_depth_limits() {
        let mut proxies = json!({"leaf":{"type":"Vless"}});
        let mut child = "leaf".to_owned();
        for depth in 0..31 {
            let name = format!("group-{depth}");
            proxies[&name] = json!({"type":"Selector","now":child,"all":[child,child]});
            child = name;
        }
        let mut listeners = json!([{"port":7893,"listen":"127.0.0.1","type":"mixed","proxy":child}]);
        assert!(validate_entry(&listeners, &proxies).is_ok());
        proxies["root"] = json!({"type":"Selector","now":"leaf","all":["leaf",child]});
        listeners[0]["proxy"] = json!("root");
        assert!(validate_entry(&listeners, &proxies).is_err());
        listeners[0]["proxy"] = json!(child);
        proxies["group-0"]["all"] = json!(["leaf", "DIRECT"]);
        assert!(validate_entry(&listeners, &proxies).is_err());
        proxies["group-0"]["all"] = json!(["leaf", child]);
        assert!(validate_entry(&listeners, &proxies).is_err());
    }

    #[test]
    fn memoized_subtree_cannot_bypass_depth_limit() {
        let mut proxies = json!({"leaf":{"type":"Vless"},
            "shared":{"type":"Selector","now":"leaf","all":["leaf"]}});
        let mut child = "shared".to_owned();
        for depth in 0..30 {
            let name = format!("deep-{depth}");
            proxies[&name] = json!({"type":"Selector","now":child,"all":[child]});
            child = name;
        }
        proxies["root"] = json!({"type":"Selector","now":"shared","all":["shared",child]});
        let listeners = json!([{"port":7893,"listen":"127.0.0.1","type":"mixed","proxy":"root"}]);
        assert!(validate_entry(&listeners, &proxies).is_err());
    }

    #[tokio::test]
    async fn verification_does_not_abort_a_slow_handshake_at_two_seconds() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8];
                socket.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
                assert!(request.len() < 4096);
            }
            assert!(request.starts_with(b"CONNECT "));
            socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(2500)).await;
            socket.shutdown().await.unwrap();
        });
        let client = verification_client(port).unwrap();
        let start = Instant::now();
        assert!(text(&client, "https://example.invalid/", 1024).await.is_err());
        assert!(start.elapsed() >= Duration::from_millis(2400));
        server.await.unwrap();
    }
    #[tokio::test]
    async fn https_uses_connect_to_explicit_gateway_and_fails_without_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            let n = socket.read(&mut bytes).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes[..n]).into_owned()
        });
        assert!(client(port)
            .unwrap()
            .get("https://not-resolvable.invalid/check")
            .send()
            .await
            .is_err());
        assert!(peer
            .await
            .unwrap()
            .starts_with("CONNECT not-resolvable.invalid:443 HTTP/1.1\r\n"));
    }
    #[tokio::test]
    async fn redirects_are_returned_without_following_other_destinations() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            socket.read(&mut bytes).await.unwrap();
            socket.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://never-follow.invalid/\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        });
        let response = client(port)
            .unwrap()
            .get("http://test.invalid/")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 302);
        peer.await.unwrap();
    }
    #[tokio::test]
    async fn latency_probe_also_caps_discarded_response_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            socket.read(&mut bytes).await.unwrap();
            let body = vec![b'x'; BODY_LIMIT + 1];
            let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(&body).await;
        });
        assert_eq!(
            probe(
                &client(port).unwrap(),
                "http://test.invalid/favicon.ico",
                false
            )
            .await["ok"],
            false
        );
        peer.await.unwrap();
    }
}

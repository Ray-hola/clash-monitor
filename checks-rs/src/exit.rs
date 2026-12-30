//! Fixed, verified exit sources; no response body or credentials in diagnostics.
use crate::{net, vpn};
use reqwest::Client;
use serde_json::{json, Value};
use std::{net::IpAddr, time::{Duration, Instant}};
use tokio::task::JoinSet;

const SOURCES: [(&str, &str); 3] = [
    ("Mullvad", "https://am.i.mullvad.net/json"),
    ("Cloudflare (Claude)", "https://claude.ai/cdn-cgi/trace"),
    ("IPinfo", "https://ipinfo.io/json"),
];

fn unavailable(reason: &str) -> Value {
    json!({"ok":false,"state":"unavailable","reason":reason})
}

pub(crate) fn network_error(error: reqwest::Error) -> Value {
    // Native TLS retains its error chain. Keep categories, not raw remote data.
    let detail = format!("{error:?}").to_lowercase();
    let certificate = detail.contains("certificate") || detail.contains("certnot")
        || detail.contains("certchain") || detail.contains("certificateverify")
        || detail.contains("-9807") || detail.contains("-9812");
    let mut result = if certificate {
        json!({"ok":false,"state":"unsafe","kind":"tls_certificate",
               "reason":"出口查询 TLS 证书验证失败"})
    } else {
        let kind = if error.is_timeout() { "timeout" }
            else if error.is_connect() { "connect_or_tls" } else { "response_transport" };
        let mut result = unavailable("出口查询连接或响应暂时不可用");
        result["kind"] = json!(kind);
        result
    };
    let cause = net::redact_error(&format!("{error:?}"));
    result["cause"] = json!(cause.chars().take(600).collect::<String>());
    result
}

fn parse(source: &str, body: &[u8]) -> Value {
    let text = match std::str::from_utf8(body) {
        Ok(text) => text,
        Err(_) => return unavailable("出口响应不是有效 UTF-8"),
    };
    let data = if source == "Cloudflare (Claude)" {
        // Check a valid explicit non-public address before the stricter parser.
        let address = text.lines().find_map(|line| line.strip_prefix("ip="));
        if address.and_then(|s| s.parse::<IpAddr>().ok()).is_some_and(|ip| !vpn::global(ip)) {
            return json!({"ok":false,"state":"unsafe","reason":"出口返回非公网 IP"});
        }
        vpn::trace_exit(text)
    } else {
        let value: Value = match serde_json::from_str(text) {
            Ok(value) => value,
            Err(_) => return unavailable("出口响应不是有效 JSON"),
        };
        if value["ip"].as_str().and_then(|s| s.parse::<IpAddr>().ok()).is_some_and(|ip| !vpn::global(ip)) {
            return json!({"ok":false,"state":"unsafe","reason":"出口返回非公网 IP"});
        }
        vpn::exit_result(&value, source)
    };
    match data {
        Ok(mut value) => {
            let safe = value["ok"] == true;
            value["state"] = json!(if safe {"safe"} else {"unsafe"});
            value["reason"] = json!(if safe {"公网出口与国家已确认"} else {"出口国家不符合要求"});
            value
        }
        Err(reason) => unavailable(&reason),
    }
}

async fn fetch(client: Client, source: String, url: String) -> Value {
    let started = Instant::now();
    let operation = async {
        let mut response = match client.get(&url).send().await {
            Ok(response) => response,
            Err(error) => return network_error(error),
        };
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let mut result = unavailable("出口查询 HTTP 状态不符合要求");
            result["kind"] = json!("http_status");
            result["http"] = json!(status);
            if status == 429 {
                if let Some(delay) = response.headers().get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.trim().parse::<u64>().ok()) {
                    result["retry_after"] = json!(delay.min(900));
                }
            }
            return result;
        }
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > net::BODY_LIMIT {
                        let mut result = unavailable("出口响应超过大小上限");
                        result["kind"] = json!("oversize");
                        return result;
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) => return network_error(error),
            }
        }
        let mut result = parse(&source, &body);
        result["http"] = json!(status);
        result["kind"] = json!(if result["state"] == "unavailable" {"invalid_response"} else {"verified_response"});
        result
    };
    let mut result = match tokio::time::timeout(Duration::from_secs(8), operation).await {
        Ok(value) => value,
        Err(_) => {
            let mut value = unavailable("出口查询超过 8 秒上限");
            value["kind"] = json!("timeout");
            value
        }
    };
    result["source"] = json!(source);
    result["elapsed_ms"] = json!(started.elapsed().as_millis());
    result
}

async fn scheduled(client: &Client, sources: &[(&str, &str)], cooldowns: &Value) -> Value {
    let mut tasks = JoinSet::new();
    let mut diagnostics = Vec::new();
    for &(source, url) in sources {
        if let Some(delay) = cooldowns[source].as_u64().filter(|d| (1..=900).contains(d)) {
            diagnostics.push(json!({"source":source,"kind":"rate_limited_skip","elapsed_ms":0,
                "detail":format!("HTTP 429 退避中，剩余 {delay} 秒，本轮没有验证结果")}));
            continue;
        }
        tasks.spawn(fetch(client.clone(), source.to_string(), url.to_string()));
    }
    let mut safe = None;
    while let Some(result) = tasks.join_next().await {
        let value = match result {
            Ok(value) => value,
            Err(_) => unavailable("出口查询任务异常结束"),
        };
        diagnostics.push(json!({"source":value["source"],"kind":value["kind"],
            "http":value["http"],"retry_after":value["retry_after"],"elapsed_ms":value["elapsed_ms"],"detail":value["reason"],"cause":value["cause"]}));
        if value["state"] == "unsafe" {
            tasks.abort_all();
            let mut value = value;
            value["diagnostics"] = json!(diagnostics);
            return value;
        }
        if value["ok"] == true && safe.is_none() { safe = Some(value); }
    }
    let mut result = safe.unwrap_or_else(|| unavailable("出口查询暂时不可用：所有来源均未返回有效结果"));
    result["diagnostics"] = json!(diagnostics);
    result
}

pub async fn query(client: &Client, cooldowns: &Value) -> Value {
    scheduled(client, &SOURCES, cooldowns).await
}

pub(crate) async fn query_all_custom(client: &Client, sources: &[(&str, &str)]) -> Vec<Value> {
    let mut tasks = JoinSet::new();
    for &(source, url) in sources {
        tasks.spawn(fetch(client.clone(), source.to_string(), url.to_string()));
    }
    let mut results = Vec::with_capacity(sources.len());
    while let Some(result) = tasks.join_next().await {
        let value = match result {
            Ok(value) => value,
            Err(_) => unavailable("出口查询任务异常结束"),
        };
        results.push(value);
    }
    results.sort_by(|a, b| {
        a["source"]
            .as_str()
            .unwrap_or("")
            .cmp(b["source"].as_str().unwrap_or(""))
    });
    results
}

pub async fn query_all_sources(client: &Client) -> Vec<Value> {
    query_all_custom(client, &SOURCES).await
}

#[cfg(test)]
async fn query_sources(client: &Client, sources: &[(&str, &str)]) -> Value {
    scheduled(client, sources, &Value::Null).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::{AsyncBufReadExt, AsyncWriteExt, BufReader}, net::TcpListener};

    #[test]
    fn missing_data_is_transient_but_domestic_or_private_exit_is_unsafe() {
        for body in [b"{}".as_slice(), b"<html>rate limited</html>", br#"{"ip":"1.1.1.1","country":"unknown"}"#] {
            assert_eq!(parse("Mullvad", body)["state"], "unavailable");
        }
        for body in [br#"{"ip":"1.1.1.1","country":"CN"}"#.as_slice(), br#"{"ip":"127.0.0.1","country":"US"}"#] {
            assert_eq!(parse("Mullvad", body)["state"], "unsafe");
        }
        assert_eq!(parse("Cloudflare (Claude)", b"ip=1.1.1.1\nloc=US\n")["state"], "safe");
        assert_eq!(parse("Cloudflare (Claude)", b"ip=192.168.1.1\nloc=US\n")["state"], "unsafe");
    }

    #[tokio::test]
    async fn unsafe_result_overrides_safe_source_without_waiting_for_stalled_source() {
        let safe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unsafe_source = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let urls = [format!("http://{}/", safe.local_addr().unwrap()),
            format!("http://{}/", unsafe_source.local_addr().unwrap()),
            format!("http://{}/", stalled.local_addr().unwrap())];
        let mut servers = Vec::new();
        for (listener, country) in [(safe, "US"), (unsafe_source, "CN")] {
            servers.push(tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                use tokio::io::AsyncReadExt;
                socket.read(&mut [0u8; 2048]).await.unwrap();
                if country == "CN" { tokio::time::sleep(Duration::from_millis(50)).await; }
                let body = format!("{{\"ip\":\"1.1.1.1\",\"country\":\"{country}\"}}");
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }));
        }
        let client = Client::builder().no_proxy().timeout(Duration::from_secs(2)).build().unwrap();
        let result = tokio::time::timeout(Duration::from_millis(500), query_sources(&client,
            &[("safe", &urls[0]), ("unsafe", &urls[1]), ("stalled", &urls[2])])).await.unwrap();
        assert_eq!(result["state"], "unsafe");
        for server in servers { server.await.unwrap(); }
    }

    #[tokio::test]
    async fn timeout_records_source_and_category_without_marking_exit_unsafe() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let client = Client::builder().no_proxy().timeout(Duration::from_millis(40)).build().unwrap();
        let result = query_sources(&client, &[("timeout fixture", &url)]).await;
        assert_eq!(result["state"], "unavailable");
        assert_eq!(result["diagnostics"][0]["kind"], "timeout");
        assert_eq!(result["diagnostics"][0]["source"], "timeout fixture");
        assert!(result["diagnostics"][0]["cause"].as_str().unwrap().contains("TimedOut"));
    }

    #[tokio::test]
    async fn exit_queries_reuse_socket_and_classify_status_and_invalid_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            for (status, body) in [(200, r#"{"ip":"1.1.1.1","country":"US"}"#), (429, "limited"), (200, "invalid"), (200, r#"{"ip":"1.1.1.1","country":"CN"}"#)] {
                loop {
                    let mut line = String::new();
                    assert!(socket.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" { break; }
                }
                socket.get_mut().write_all(format!("HTTP/1.1 {status} Test\r\nRetry-After: 180\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            }
        });
        let client = Client::builder().no_proxy().timeout(Duration::from_secs(2)).build().unwrap();
        let sources = [("Mullvad", url.as_str())];
        assert_eq!(query_sources(&client, &sources).await["state"], "safe");
        let limited = query_sources(&client, &sources).await;
        assert_eq!(limited["state"], "unavailable");
        assert_eq!(limited["diagnostics"][0]["http"], 429);
        assert_eq!(limited["diagnostics"][0]["retry_after"], 180);
        let none = scheduled(&client, &sources, &json!({"Mullvad":180})).await;
        assert_eq!(none["state"], "unavailable");
        assert_eq!(none["diagnostics"][0]["kind"], "rate_limited_skip");
        assert_eq!(query_sources(&client, &sources).await["diagnostics"][0]["kind"], "invalid_response");
        let partial = scheduled(&client, &[("IPinfo", url.as_str()), sources[0]],
                                &json!({"IPinfo":60})).await;
        assert_eq!(partial["state"], "unsafe");
        assert_eq!(partial["diagnostics"][0]["kind"], "rate_limited_skip");
        server.await.unwrap();
    }
}

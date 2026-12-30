use crate::net;
use reqwest::Client;
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const TARGET: &str = "https://claude.ai/robots.txt";

fn network_error(error: reqwest::Error) -> Value {
    let detail = net::redact_error(&format!("{error:?}"));
    json!({"ok":false,"kind":if error.is_timeout() {"timeout"} else {"connection"},
        "status":0,"detail":detail.chars().take(600).collect::<String>()})
}

#[cfg(test)]
async fn check(client: &Client, url: &str) -> Value {
    send(client.get(url)).await
}

async fn send(request: reqwest::RequestBuilder) -> Value {
    let start = Instant::now();
    let result = async {
        let mut response = request.send().await.map_err(network_error)?;
        let status = response.status().as_u16();
        if status != 200 {
            return Ok(json!({"ok":false,"kind":"http_status","status":status}));
        }
        let mut size = 0;
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            size += chunk.len();
            if size > net::BODY_LIMIT {
                return Ok(json!({"ok":false,"kind":"oversize","status":status}));
            }
        }
        Ok::<_, Value>(json!({"ok":true,"kind":"ok","status":status}))
    }.await;
    let mut report = result.unwrap_or_else(|error| error);
    report["elapsed_ms"] = json!(start.elapsed().as_millis());
    report
}

async fn probe(client: &Client, url: &str, port: u16, retry: bool) -> Value {
    let seconds = if port == net::MANAGED_UPSTREAM { 8 } else if retry { 7 } else { 4 };
    send(client.get(url).timeout(Duration::from_secs(seconds))).await
}

struct HealthCommand {
    retry: bool,
    target_port: u16,
    proxy_auth: Option<net::ProxyAuth>,
}

fn parse_command(command: &[u8], default_port: u16) -> net::Result<HealthCommand> {
    if command == b"probe\n" {
        return Ok(HealthCommand {
            retry: false,
            target_port: default_port,
            proxy_auth: None,
        });
    }
    if command == b"retry\n" {
        return Ok(HealthCommand {
            retry: true,
            target_port: default_port,
            proxy_auth: None,
        });
    }
    if !command.ends_with(b"\n") {
        return Err("无效健康检查指令".into());
    }
    let input: Value = serde_json::from_slice(command).map_err(|_| "无效健康检查指令")?;
    if !input.is_object() {
        return Err("无效健康检查指令".into());
    }
    let op = match input.get("op").or_else(|| input.get("cmd")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if matches!(s.as_str(), "probe" | "retry") => Some(s.as_str()),
        Some(_) => return Err("无效健康检查指令".into()),
    };
    let retry_flag = match input.get("retry") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(v)) => *v,
        Some(_) => return Err("无效健康检查指令".into()),
    };
    let retry = op == Some("retry") || retry_flag;
    let proxy_auth = net::ProxyAuth::from_json(&input["proxy_auth"])?;
    let internal_port = net::parse_internal_port(&input["internal_port"], default_port)?;
    if internal_port.is_some() && proxy_auth.is_none() {
        return Err("内部代理端口需要认证凭据".into());
    }
    Ok(HealthCommand {
        retry,
        target_port: internal_port.unwrap_or(default_port),
        proxy_auth,
    })
}

pub async fn run(port: u16) -> net::Result<()> {
    if !matches!(port, net::UPSTREAM | net::MANAGED_UPSTREAM) {
        return Err("健康检测仅允许固定专用代理入口".into());
    }
    // Reuse the native TLS connection pool. No redirects or environment proxies.
    let mut client_port = port;
    let mut client_auth: Option<net::ProxyAuth> = None;
    let mut client = net::health_client_with_auth(port, None)?;
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    loop {
        let mut command = Vec::new();
        let count = (&mut reader).take(8193).read_until(b'\n', &mut command).await
            .map_err(|_| "读取健康检查指令失败")?;
        if count == 0 { return Ok(()); }
        if command.len() > 8192 || !command.ends_with(b"\n") {
            return Err("无效健康检查指令".into());
        }
        let parsed = parse_command(&command, port)?;
        if parsed.target_port != client_port || parsed.proxy_auth != client_auth {
            client = net::health_client_with_auth(parsed.target_port, parsed.proxy_auth.as_ref())?;
            client_port = parsed.target_port;
            client_auth = parsed.proxy_auth;
        }
        let result = probe(&client, TARGET, port, parsed.retry).await;
        // A cold-start and a timeout retry both get the longer deadline. Drop
        // only a failed pool, so the second confirmation can reuse trusted TLS.
        if result["kind"] == "timeout" {
            client = net::health_client_with_auth(client_port, client_auth.as_ref())?;
        }
        let mut report = result.to_string();
        report.push('\n');
        output.write_all(report.as_bytes()).await.map_err(|_| "健康检查控制台已关闭")?;
        output.flush().await.map_err(|_| "健康检查控制台已关闭")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn successful_probes_reuse_one_connection_and_read_the_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            for _ in 0..3 {
                let mut request = String::new();
                loop {
                    let mut line = String::new();
                    assert!(socket.read_line(&mut line).await.unwrap() > 0);
                    request.push_str(&line);
                    if line == "\r\n" { break; }
                }
                assert!(request.starts_with("GET /robots.txt "));
                socket.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
            }
        });
        let client = Client::builder().no_proxy().timeout(Duration::from_secs(2)).build().unwrap();
        for _ in 0..3 {
            assert_eq!(check(&client, &format!("http://127.0.0.1:{port}/robots.txt")).await["ok"], true);
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn incomplete_body_times_out_and_non_200_is_not_healthy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for status in [200, 503] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buffer = [0; 4096];
                socket.read(&mut buffer).await.unwrap();
                socket.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: 999\r\n\r\n").as_bytes()).await.unwrap();
                if status == 200 { tokio::time::sleep(Duration::from_millis(100)).await; }
            }
        });
        let client = Client::builder().no_proxy().timeout(Duration::from_millis(50)).build().unwrap();
        let url = format!("http://127.0.0.1:{port}/");
        assert_eq!(check(&client, &url).await["kind"], "timeout");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(check(&client, &url).await["kind"], "http_status");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn health_worker_rejects_other_ports() {
        assert!(run(7897).await.is_err());
        assert!(run(0).await.is_err());
    }

    #[tokio::test]
    async fn health_client_uses_proxy_and_never_accepts_connect_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut first = String::new();
            socket.read_line(&mut first).await.unwrap();
            assert!(first.starts_with("CONNECT claude.ai:443 "));
            socket.get_mut().write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        });
        let client = net::health_client(port).unwrap();
        let result = check(&client, TARGET).await;
        assert_eq!(result["ok"], false);
        assert_eq!(result["kind"], "connection");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tls_verification_is_required_and_trusted_tls_is_reused() {
        use std::io::{Read, Write};
        let folder = tempfile::tempdir().unwrap();
        let cert_path = folder.path().join("cert.pem");
        let key_path = folder.path().join("key.pem");
        let config = folder.path().join("openssl.cnf");
        std::fs::write(&config, "[req]\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\n[v3]\nsubjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n").unwrap();
        let generated = std::process::Command::new("/usr/bin/openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-config"])
            .arg(&config).arg("-keyout").arg(&key_path).arg("-out").arg(&cert_path)
            .output().unwrap();
        assert!(generated.status.success());
        let cert = std::fs::read(cert_path).unwrap();
        let key = std::fs::read(key_path).unwrap();
        let identity = native_tls::Identity::from_pkcs8(&cert, &key).unwrap();
        let acceptor = native_tls::TlsAcceptor::new(identity).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            // Native TLS may report the client's rejection at accept or at read.
            if let Ok(mut rejected) = acceptor.accept(socket) {
                let _ = rejected.read(&mut [0u8; 1]);
            }
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut tls = acceptor.accept(socket).unwrap();
            for _ in 0..3 {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    tls.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 8192);
                }
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
                tls.flush().unwrap();
            }
        });
        let url = format!("https://localhost:{port}/robots.txt");
        let untrusted = Client::builder().no_proxy().timeout(Duration::from_secs(3)).build().unwrap();
        let error = untrusted.get(&url).send().await.unwrap_err();
        let rejected = crate::exit::network_error(error);
        assert_eq!(rejected["ok"], false);
        assert_eq!(rejected["state"], "unsafe", "{rejected}");
        assert_eq!(rejected["kind"], "tls_certificate");
        let trusted = Client::builder().no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(&cert).unwrap())
            .timeout(Duration::from_secs(3)).build().unwrap();
        for retry in [true, true, false] {
            let report = probe(&trusted, &url, net::UPSTREAM, retry).await;
            assert_eq!(report["ok"], true, "{report}");
        }
        server.join().unwrap();
    }

    #[test]
    fn health_command_parser_preserves_legacy_text_and_validates_json_auth() {
        let legacy = parse_command(b"probe\n", net::UPSTREAM).unwrap();
        assert!(!legacy.retry);
        assert_eq!(legacy.target_port, net::UPSTREAM);
        assert_eq!(legacy.proxy_auth, None);

        let legacy_retry = parse_command(b"retry\n", net::MANAGED_UPSTREAM).unwrap();
        assert!(legacy_retry.retry);
        assert_eq!(legacy_retry.target_port, net::MANAGED_UPSTREAM);
        assert_eq!(legacy_retry.proxy_auth, None);

        let layer2 = parse_command(
            br#"{"op":"probe","proxy_auth":{"user":"u1","pass":"p1"}}"#.iter().copied().chain(std::iter::once(b'\n')).collect::<Vec<_>>().as_slice(),
            net::MANAGED_UPSTREAM,
        )
        .unwrap();
        assert!(!layer2.retry);
        assert_eq!(layer2.target_port, net::MANAGED_UPSTREAM);
        assert_eq!(layer2.proxy_auth, Some(net::ProxyAuth::new("u1", "p1").unwrap()));

        let layer1b = parse_command(
            b"{\"retry\":true,\"internal_port\":55123,\"proxy_auth\":{\"user\":\"checks\",\"pass\":\"tok\"}}\n",
            net::MANAGED_UPSTREAM,
        )
        .unwrap();
        assert!(layer1b.retry);
        assert_eq!(layer1b.target_port, 55123);
        assert_eq!(layer1b.proxy_auth, Some(net::ProxyAuth::new("checks", "tok").unwrap()));

        for bad in [
            b"probe".as_slice(),
            b"unknown\n",
            b"{\"op\":\"evil\"}\n",
            b"{\"retry\":\"yes\"}\n",
            b"{\"internal_port\":55123}\n",
            b"{\"internal_port\":7893,\"proxy_auth\":{\"user\":\"u\",\"pass\":\"p\"}}\n",
            b"{\"proxy_auth\":{\"user\":\"bad:u\",\"pass\":\"p\"}}\n",
        ] {
            assert!(parse_command(bad, net::MANAGED_UPSTREAM).is_err());
        }
    }

    #[tokio::test]
    async fn authenticated_health_client_sends_credentials_and_never_leaks_secret_in_detail() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            socket
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            req
        });
        let auth = net::ProxyAuth::new("mihomo-user", "ultra-secret-pass-99").unwrap();
        let client = net::health_client_with_auth(port, Some(&auth)).unwrap();
        let result = check(&client, TARGET).await;
        assert_eq!(result["ok"], false);
        assert_eq!(result["kind"], "connection");
        let detail = result["detail"].as_str().unwrap_or("");
        assert!(!detail.contains("ultra-secret-pass-99"), "{detail}");
        let req = server.await.unwrap();
        assert!(req.starts_with("CONNECT claude.ai:443 "));
        assert!(req.to_ascii_lowercase().contains("proxy-authorization: basic "));
    }
}

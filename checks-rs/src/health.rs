use crate::net;
use reqwest::Client;
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const TARGET: &str = "https://claude.ai/robots.txt";

fn network_error(error: reqwest::Error) -> Value {
    json!({"ok":false,"kind":if error.is_timeout() {"timeout"} else {"connection"},
        "status":0,"detail":format!("{error:?}").chars().take(600).collect::<String>()})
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

pub async fn run(port: u16) -> net::Result<()> {
    if !matches!(port, net::UPSTREAM | net::MANAGED_UPSTREAM) {
        return Err("健康检测仅允许固定专用代理入口".into());
    }
    // Reuse the native TLS connection pool. No redirects or environment proxies.
    let mut client = net::health_client(port)?;
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    loop {
        let mut command = Vec::new();
        let count = (&mut reader).take(32).read_until(b'\n', &mut command).await
            .map_err(|_| "读取健康检查指令失败")?;
        if count == 0 { return Ok(()); }
        let retry = match command.as_slice() {
            b"probe\n" => false,
            b"retry\n" => true,
            _ => return Err("无效健康检查指令".into()),
        };
        let result = probe(&client, TARGET, port, retry).await;
        // A cold-start and a timeout retry both get the longer deadline. Drop
        // only a failed pool, so the second confirmation can reuse trusted TLS.
        if result["kind"] == "timeout" {
            client = net::health_client(port)?;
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
}

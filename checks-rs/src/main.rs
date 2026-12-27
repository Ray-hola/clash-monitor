mod exit;
mod gateway;
mod health;
mod listeners;
mod net;
mod resolver;
mod server;
mod vpn;

use serde_json::{json, Value};
use tokio::io::AsyncReadExt;

#[tokio::main(worker_threads = 3)]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    let mut port = 0u16;
    let mut device = None;
    let mut i = 1;
    while i < args.len() {
        let Some(value) = args.get(i + 1) else {
            std::process::exit(2)
        };
        match args[i].as_str() {
            "--port" => port = value.parse().unwrap_or_else(|_| std::process::exit(2)),
            "--device" => device = Some(value.as_str()),
            _ => std::process::exit(2),
        }
        i += 2;
    }
    match mode {
        "health" => {
            if health::run(port).await.is_err() { std::process::exit(1); }
        }
        "vpn-serve" => {
            if vpn::run(port, device).await.is_err() { std::process::exit(1); }
        }
        "serve" => server::run(port).await,
        "resolver-sample" => match resolver::sample(port).await {
            Ok(sample) => println!("{sample}"),
            Err(_) => std::process::exit(1),
        },
        "vpn" if port > 0 => {
            let mut bytes = Vec::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::io::stdin().take(8193).read_to_end(&mut bytes),
            )
            .await;
            let report = if matches!(read, Ok(Ok(_))) && bytes.len() <= 8192 {
                let input: Value = serde_json::from_slice(&bytes).unwrap_or(json!(null));
                vpn::check(port, device, &input["proxy_env"]).await
            } else {
                vpn::failure("检测输入无效或超时")
            };
            println!("{report}");
            if report["ok"] != true {
                std::process::exit(1);
            }
        }
        _ => std::process::exit(2),
    }
}

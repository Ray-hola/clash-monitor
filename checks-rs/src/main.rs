mod exit;
mod gateway;
mod geo_drift;
mod health;
mod listeners;
mod net;
mod resolver;
mod server;
mod vpn;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

#[tokio::main(worker_threads = 3)]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    let mut port = 0u16;
    let mut proxy_port: Option<u16> = None;
    let mut expected_country: Option<String> = None;
    let mut device = None;
    let mut i = 1;
    while i < args.len() {
        let Some(value) = args.get(i + 1) else {
            std::process::exit(2)
        };
        match args[i].as_str() {
            "--port" => port = value.parse().unwrap_or_else(|_| std::process::exit(2)),
            "--device" => device = Some(value.as_str()),
            "--proxy" => {
                let parsed = geo_drift::parse_loopback_proxy_arg(value)
                    .unwrap_or_else(|_| std::process::exit(2));
                proxy_port = Some(parsed);
            }
            "--expected-country" => {
                let normalized = geo_drift::normalize_country_code(value)
                    .unwrap_or_else(|| std::process::exit(2));
                expected_country = Some(normalized);
            }
            _ => std::process::exit(2),
        }
        i += 2;
    }
    if mode != "geo-drift" && (proxy_port.is_some() || expected_country.is_some()) {
        std::process::exit(2);
    }
    match mode {
        "geo-drift" => {
            if let Some(pp) = proxy_port {
                if port > 0 && port != pp {
                    std::process::exit(2);
                }
                port = pp;
            }
            if !geo_drift::geo_drift_port_allowed(port) {
                std::process::exit(2);
            }
            let stdin_opts = if unsafe { libc::isatty(libc::STDIN_FILENO) } == 0 {
                let mut bytes = Vec::new();
                let read = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    tokio::io::stdin().take(8193).read_to_end(&mut bytes),
                )
                .await;
                if !matches!(read, Ok(Ok(_))) || bytes.len() > 8192 {
                    println!("{}", geo_drift::failure("geo-drift 输入无效或超时"));
                    std::process::exit(1);
                }
                match geo_drift::parse_stdin_options(&bytes, port) {
                    Ok(opts) => opts,
                    Err(reason) => {
                        println!("{}", geo_drift::failure(&reason));
                        std::process::exit(1);
                    }
                }
            } else {
                geo_drift::GeoDriftStdinOptions {
                    internal_port: None,
                    proxy_auth: None,
                    expected_country: None,
                }
            };
            let effective_expected = expected_country.or(stdin_opts.expected_country);
            let report = geo_drift::run(
                port,
                stdin_opts.internal_port,
                stdin_opts.proxy_auth.as_ref(),
                effective_expected.as_deref(),
            )
            .await;
            println!("{report}");
            if report["ok"] != true {
                std::process::exit(1);
            }
        }
        "health" => {
            if health::run(port).await.is_err() { std::process::exit(1); }
        }
        "vpn-serve" => {
            if vpn::run(port, device).await.is_err() { std::process::exit(1); }
        }
        "serve" => server::run(port).await,
        "resolver-sample" => {
            let (internal_port, proxy_auth, managed) = if unsafe { libc::isatty(libc::STDIN_FILENO) } == 0 {
                let mut bytes = Vec::new();
                let mut reader = BufReader::new(tokio::io::stdin());
                let read = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    (&mut reader).take(8193).read_until(b'\n', &mut bytes),
                )
                .await;
                if !matches!(read, Ok(Ok(_))) || bytes.len() > 8192 {
                    std::process::exit(1);
                }
                match resolver::parse_stdin_options_full(&bytes, port) {
                    Ok(options) => options,
                    Err(_) => std::process::exit(1),
                }
            } else {
                (None, None, false)
            };
            match resolver::sample_with_options_full(port, internal_port, proxy_auth.as_ref(), managed).await {
                Ok(sample) => println!("{sample}"),
                Err(_) => std::process::exit(1),
            }
        }
        "vpn" if port > 0 => {
            let mut bytes = Vec::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::io::stdin().take(8193).read_to_end(&mut bytes),
            )
            .await;
            let report = if matches!(read, Ok(Ok(_))) && bytes.len() <= 8192 {
                let input: Value = serde_json::from_slice(&bytes).unwrap_or(json!(null));
                if input.is_object() {
                    match vpn::parse_request_auth(&input, port) {
                        Ok((internal_port, proxy_auth)) => {
                            vpn::check_with_options(
                                port,
                                device,
                                &input["proxy_env"],
                                internal_port,
                                proxy_auth.as_ref(),
                            )
                            .await
                        }
                        Err(reason) => vpn::failure(&reason),
                    }
                } else {
                    vpn::check(port, device, &input["proxy_env"]).await
                }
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

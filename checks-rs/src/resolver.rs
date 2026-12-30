//! One small round of the existing diagnostic probes. No system DNS baseline,
//! credentials, user-supplied URLs, result cache or raw response in the output.
use crate::{net, server, vpn};
use serde_json::{json, Value};
use std::{collections::BTreeSet, net::IpAddr};

#[derive(Default)]
struct Observations {
    resolvers: BTreeSet<IpAddr>,
    countries: BTreeSet<String>,
    unknown: bool,
    non_public: bool,
    sources: usize,
}

impl Observations {
    fn record(&mut self, ip: &str, country: &Value) -> bool {
        let Ok(ip) = ip.parse::<IpAddr>() else {
            return false;
        };
        self.non_public |= !vpn::global(ip);
        self.resolvers.insert(ip);
        let code = country.as_str().unwrap_or("").trim().to_ascii_uppercase();
        if code.len() == 2
            && code.bytes().all(|c| c.is_ascii_uppercase())
            && !matches!(code.as_str(), "XX" | "ZZ")
        {
            self.countries.insert(code);
        } else {
            self.unknown = true;
        }
        true
    }

    fn ingest(&mut self, key: &str, body: &str) -> &'static str {
        let Ok(value) = serde_json::from_str::<Value>(body) else {
            return "invalid_json";
        };
        let mut found = false;
        if key == "dns-fastly" {
            let row = &value["dns_resolver_info"];
            found = self.record(row["ip"].as_str().unwrap_or(""), &row["cc"]);
        } else if let Some(rows) = value.as_object().filter(|r| r.len() <= 64) {
            for (ip, row) in rows {
                match key {
                    "dns-surfshark" if row.is_object() => {
                        found |= self.record(ip, &row["CountryCode"])
                    }
                    "dns-v4" | "dns-v6" if row.is_array() => found |= self.record(ip, &row[0]),
                    _ => {}
                }
            }
        }
        self.sources += usize::from(found);
        if found {
            "sample"
        } else {
            "no_resolver"
        }
    }

    fn summary(&self) -> Value {
        json!({"count": self.resolvers.len(), "countries": self.countries, "unknown": self.unknown,
               "non_public": self.non_public, "sources": self.sources})
    }
}

fn transport(error: reqwest::Error) -> String {
    // Only return the fixed category; the error chain can contain a full URL.
    crate::exit::network_error(error)["kind"]
        .as_str()
        .unwrap_or("response_transport")
        .to_string()
}

async fn request(client: &reqwest::Client, url: &str) -> net::Result<String> {
    let mut response = client.get(url).send().await.map_err(transport)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("http_{}", response.status().as_u16()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport)? {
        if bytes.len() + chunk.len() > 32768 {
            return Err("oversize".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| "invalid_json".into())
}

#[cfg(test)]
pub fn parse_stdin_options(
    bytes: &[u8],
    app_port: u16,
) -> net::Result<(Option<u16>, Option<net::ProxyAuth>)> {
    let (internal_port, proxy_auth, _) = parse_stdin_options_full(bytes, app_port)?;
    Ok((internal_port, proxy_auth))
}

pub fn parse_stdin_options_full(
    bytes: &[u8],
    app_port: u16,
) -> net::Result<(Option<u16>, Option<net::ProxyAuth>, bool)> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok((None, None, false));
    }
    let input: Value = serde_json::from_slice(bytes).map_err(|_| "采样指令无效")?;
    if !input.is_object() {
        return Err("采样指令无效".into());
    }
    let proxy_auth = net::ProxyAuth::from_json(&input["proxy_auth"])?;
    let internal_port = net::parse_internal_port(&input["internal_port"], app_port)?;
    let managed = match input.get("managed") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(v)) => *v,
        Some(_) => return Err("采样指令无效".into()),
    };
    if internal_port.is_some() && proxy_auth.is_none() {
        return Err("内部代理端口需要认证凭据".into());
    }
    if managed && (internal_port.is_none() || proxy_auth.is_none()) {
        return Err("内置模式采样需要内部代理端口与认证凭据".into());
    }
    Ok((internal_port, proxy_auth, managed))
}

#[allow(dead_code)]
pub async fn sample(port: u16) -> net::Result<Value> {
    sample_with_options(port, None, None).await
}

#[allow(dead_code)]
pub async fn sample_with_options(
    port: u16,
    internal_port: Option<u16>,
    proxy_auth: Option<&net::ProxyAuth>,
) -> net::Result<Value> {
    sample_with_options_full(port, internal_port, proxy_auth, false).await
}

pub async fn sample_with_options_full(
    port: u16,
    internal_port: Option<u16>,
    proxy_auth: Option<&net::ProxyAuth>,
    managed: bool,
) -> net::Result<Value> {
    if !net::gateway_port_allowed(port) || net::saved_port()? != port {
        return Err("网关端口未核实".into());
    }
    if let Some(ip) = internal_port {
        if !net::gateway_port_allowed(ip) || ip == port || proxy_auth.is_none() {
            return Err("内部网关端口或认证凭据无效".into());
        }
    }
    if managed && (internal_port.is_none() || proxy_auth.is_none()) {
        return Err("内置模式采样需要内部代理端口与认证凭据".into());
    }
    // The owning guard also checks its live generation, leases and manual block.
    // In 0.7.0 authenticated mode (`internal_port` + `proxy_auth`), built-in mode
    // enforces `Gate.permitted()` and root `cm-helper` audit over Listener 1B, and
    // external TUN mode inspects Clash Verge TUN directly — immune to any leftover
    // 0.6.2 `/var/run/clash-chromium-<uid>` directory on disk during upgrade.
    if internal_port.is_some() && proxy_auth.is_some() {
        if !managed {
            net::inspect_tun().await?;
        }
    } else {
        net::inspect_protection().await?;
    }
    let target_port = internal_port.unwrap_or(port);
    let client = net::resolver_client_with_auth(target_port, proxy_auth)?;
    let mut jobs = tokio::task::JoinSet::new();
    let mut diagnostics = json!({});
    for key in server::DNS_KEYS {
        diagnostics[key] = json!({"kind":"task_failed"});
        let (url, _) = server::probe_url(key)?;
        let client = client.clone();
        jobs.spawn(async move {
            let start = std::time::Instant::now();
            (
                key,
                request(&client, &url).await,
                start.elapsed().as_millis(),
            )
        });
    }
    let mut seen = Observations::default();
    while let Some(item) = jobs.join_next().await {
        if let Ok((key, outcome, ms)) = item {
            let kind = match outcome {
                Ok(body) => seen.ingest(key, &body).to_string(),
                Err(category) => category,
            };
            diagnostics[key] = json!({"kind":kind, "ms":ms});
        }
    }
    let mut result = seen.summary();
    result["diagnostics"] = diagnostics;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_and_keeps_warning_even_with_conflicting_regions() {
        let mut sample = Observations::default();
        sample.ingest(
            "dns-fastly",
            r#"{"dns_resolver_info":{"ip":"1.1.1.1","cc":"US"}}"#,
        );
        sample.ingest("dns-v4", r#"{"1.1.1.1":["cn","secret"]}"#);
        sample.ingest("dns-v6", r#"{"2606:4700:4700::1111":["US"]}"#);
        sample.ingest("dns-surfshark", r#"{"8.8.8.8":{"CountryCode":"JP"}}"#);
        assert_eq!(
            sample.summary(),
            json!({"count":3,"sources":4,"countries":["CN","JP","US"],
                                           "unknown":false,"non_public":false})
        );
    }

    #[test]
    fn missing_invalid_private_or_unknown_data_is_not_clean() {
        let mut sample = Observations::default();
        assert_eq!(sample.ingest("dns-v4", "invalid"), "invalid_json");
        assert_eq!(
            sample.ingest("dns-v6", r#"{"cache":["CN"],"1.2.3.4":false}"#),
            "no_resolver"
        );
        assert_eq!(
            sample.ingest(
                "dns-fastly",
                r#"{"dns_resolver_info":{"ip":"not found"},"client_ip_info":{"ip":"1.1.1.1","cc":"US"}}"#
            ),
            "no_resolver"
        );
        assert_eq!(sample.sources, 0);
        sample.ingest(
            "dns-surfshark",
            r#"{"192.168.1.1":{"CountryCode":"not a country"}}"#,
        );
        assert!(sample.unknown && sample.non_public && sample.countries.is_empty());
    }

    #[tokio::test]
    async fn cannot_select_upstream_or_invalid_port() {
        for port in [0, net::UPSTREAM, net::MANAGED_UPSTREAM] {
            assert!(sample(port).await.is_err());
        }
    }

    #[test]
    fn stdin_options_allow_empty_legacy_and_validate_internal_port_auth() {
        assert_eq!(parse_stdin_options(b"", 55065).unwrap(), (None, None));
        assert_eq!(parse_stdin_options(b"  \n", 55065).unwrap(), (None, None));
        let auth = net::ProxyAuth::new("resolver", "tok-123").unwrap();
        assert_eq!(
            parse_stdin_options(
                br#"{"internal_port":55123,"proxy_auth":{"user":"resolver","pass":"tok-123"}}"#,
                55065
            )
            .unwrap(),
            (Some(55123), Some(auth.clone()))
        );
        assert_eq!(
            parse_stdin_options_full(
                br#"{"internal_port":55123,"proxy_auth":{"user":"resolver","pass":"tok-123"},"managed":true}"#,
                55065
            )
            .unwrap(),
            (Some(55123), Some(auth), true)
        );
        for bad in [
            b"not json".as_slice(),
            b"[]",
            br#"{"internal_port":55123}"#,
            br#"{"internal_port":55065,"proxy_auth":{"user":"resolver","pass":"tok"}}"#,
            br#"{"internal_port":17893,"proxy_auth":{"user":"resolver","pass":"tok"}}"#,
            br#"{"managed":true}"#,
            br#"{"managed":"yes","internal_port":55123,"proxy_auth":{"user":"resolver","pass":"tok"}}"#,
        ] {
            assert!(parse_stdin_options(bad, 55065).is_err());
        }
    }
}

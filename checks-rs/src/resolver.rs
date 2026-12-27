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

pub async fn sample(port: u16) -> net::Result<Value> {
    if !net::gateway_port_allowed(port) || net::saved_port()? != port {
        return Err("网关端口未核实".into());
    }
    // The owning guard also checks its live generation, leases and manual block.
    net::inspect_protection().await?;
    let client = net::resolver_client(port)?;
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
}

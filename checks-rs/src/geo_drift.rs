//! Passive, TLS-verified Google region signal probe and multi-source geo-drift detector.
//!
//! Security & honesty invariants:
//! - Strict TLS verification (native-tls via `net::client_with_auth`; never disables cert checks).
//! - Explicit redirect policy `Policy::none()` so redirect targets are inspected without following
//!   arbitrary cross-domain chains.
//! - Zero raw HTML bodies, cookies, query strings, or credentials are logged or emitted in JSON.
//! - Zero fake-GPS, zero automated form submission, zero adversarial scraping.
//! - Fail-closed: network errors, timeouts, captchas/sorry pages, or missing signals are reported
//!   as `unknown` (`ok: false`), never silently marked clean.

use crate::{exit, net, vpn};
use reqwest::{header::HeaderMap, Client};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const GOOGLE_PROBE_URL: &str = "https://www.google.com/";
const GOOGLE_PROBE_HOST: &str = "www.google.com";
const GOOGLE_PROBE_TIMEOUT_SECS: u64 = 8;

/// Parsed stdin options for the `geo-drift` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoDriftStdinOptions {
    pub internal_port: Option<u16>,
    pub proxy_auth: Option<net::ProxyAuth>,
    pub expected_country: Option<String>,
}

/// Result of parsing a Google HTTP response's headers/redirect metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleRegionSignal {
    pub state: &'static str, // "observed" | "unknown" | "unsafe"
    pub kind: &'static str,
    pub observed_country: Option<String>,
    pub domain_redirect: Option<String>,
    pub http_status: Option<u16>,
    pub reason: String,
}

/// Normalize a 2-letter ISO country code or common English/Chinese country name
/// into an uppercase ISO-3166-1 alpha-2 code.
pub fn normalize_country_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "UNKNOWN" | "N/A" | "NONE" | "NULL" | "--" | "XX" | "ZZ" | "T1"
    ) {
        return None;
    }
    if upper.len() == 2 && upper.bytes().all(|b| b.is_ascii_uppercase()) {
        return Some(match upper.as_str() {
            "UK" => "GB".to_string(),
            _ => upper,
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    let mapped = match lower.as_str() {
        "united states" | "united states of america" | "usa" | "u.s." | "u.s.a." => "US",
        "hong kong" | "hong kong sar" | "hong kong sar china" | "hkg" => "HK",
        "china" | "chn" | "people's republic of china" | "mainland china" | "中国" => "CN",
        "macao" | "macau" | "macao sar" | "mac" => "MO",
        "taiwan" | "taiwan, province of china" | "twn" => "TW",
        "japan" | "jpn" => "JP",
        "singapore" | "sgp" => "SG",
        "united kingdom" | "great britain" | "britain" | "england" | "gbr" => "GB",
        "germany" | "deu" => "DE",
        "france" | "fra" => "FR",
        "netherlands" | "the netherlands" | "nld" => "NL",
        "canada" | "can" => "CA",
        "australia" | "aus" => "AU",
        "new zealand" | "nzl" => "NZ",
        "south korea" | "korea" | "republic of korea" | "korea, republic of" | "kor" => "KR",
        "north korea" | "democratic people's republic of korea" | "prk" => "KP",
        "switzerland" | "che" => "CH",
        "sweden" | "swe" => "SE",
        "ireland" | "irl" => "IE",
        "italy" | "ita" => "IT",
        "spain" | "esp" => "ES",
        "poland" | "pol" => "PL",
        "india" | "ind" => "IN",
        "brazil" | "bra" => "BR",
        "mexico" | "mex" => "MX",
        "indonesia" | "idn" => "ID",
        "thailand" | "tha" => "TH",
        "vietnam" | "viet nam" | "vnm" => "VN",
        "malaysia" | "mys" => "MY",
        "philippines" | "phl" => "PH",
        "turkey" | "turkiye" | "türkiye" | "tur" => "TR",
        "united arab emirates" | "uae" | "are" => "AE",
        "russia" | "russian federation" | "rus" => "RU",
        "belarus" | "blr" => "BY",
        "iran" | "iran, islamic republic of" | "irn" => "IR",
        "syria" | "syrian arab republic" | "syr" => "SY",
        "cuba" | "cub" => "CU",
        "ukraine" | "ukr" => "UA",
        "finland" | "fin" => "FI",
        "norway" | "nor" => "NO",
        "denmark" | "dnk" => "DK",
        "belgium" | "bel" => "BE",
        "austria" | "aut" => "AT",
        "czechia" | "czech republic" | "cze" => "CZ",
        "portugal" | "prt" => "PT",
        _ => return None,
    };
    Some(mapped.to_string())
}

/// Extract a sanitized lowercase host from an HTTP `Location` / `Content-Location` URL.
/// Rejects control characters, userinfo (`@`), and non-HTTP(S) schemes.
/// Never returns paths, query strings, or credentials.
pub fn extract_redirect_host(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let rest = if let Some(s) = trimmed.strip_prefix("https://") {
        s
    } else if let Some(s) = trimmed.strip_prefix("http://") {
        s
    } else if let Some(s) = trimmed.strip_prefix("//") {
        s
    } else {
        // Relative redirect such as `/sorry/index`
        return None;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host_part = authority.split(':').next().unwrap_or("");
    let host = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    let path_and_query = &rest[authority_end..];
    let path_only = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    Some((host, path_only))
}

/// Map a sanitized Google host (e.g. `www.google.com.hk`, `www.google.cn`,
/// `www.google.co.jp`, `www.google.com`) to an ISO-3166-1 alpha-2 country code.
pub fn google_host_to_country(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }
    if h == "g.cn" || h.ends_with(".g.cn") {
        return Some("CN".to_string());
    }
    // Reject Google interstitial/challenge/auth hosts as region signals.
    if h == "sorry.google.com"
        || h.ends_with(".sorry.google.com")
        || h == "consent.google.com"
        || h.starts_with("consent.google.")
        || h == "accounts.google.com"
        || h == "ipv4.google.com"
        || h == "ipv6.google.com"
    {
        return None;
    }
    let labels: Vec<&str> = h.split('.').collect();
    let google_idx = labels.iter().position(|&l| l == "google")?;
    // Allow optional leading subdomains like `www.` or `m.` only.
    if google_idx > 1 {
        return None;
    }
    if google_idx == 1 && !matches!(labels[0], "www" | "m") {
        return None;
    }
    let suffix = &labels[google_idx + 1..];
    match suffix {
        ["com"] => Some("US".to_string()),
        ["com", cc] | ["co", cc] => normalize_country_code(cc),
        [cc] if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic()) => {
            normalize_country_code(cc)
        }
        _ => None,
    }
}

/// Extract a region country code from safe non-secret HTTP response headers if present.
fn header_country_hint(headers: &HeaderMap) -> Option<String> {
    for name in [
        "x-geo-country",
        "x-country-code",
        "x-appengine-country",
        "cf-ipcountry",
    ] {
        if let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) {
            if let Some(code) = normalize_country_code(val) {
                return Some(code);
            }
        }
    }
    None
}

/// Parse Google's region signal purely from HTTP status and response headers
/// (no HTML body, no cookies).
pub fn parse_google_signal(
    status: u16,
    headers: &HeaderMap,
    requested_host: &str,
) -> GoogleRegionSignal {
    // 1. Redirect responses (301, 302, 303, 307, 308): inspect `Location`.
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let Some(loc_raw) = headers.get("location").and_then(|v| v.to_str().ok()) else {
            return GoogleRegionSignal {
                state: "unknown",
                kind: "missing_location",
                observed_country: None,
                domain_redirect: None,
                http_status: Some(status),
                reason: "Google 重定向响应缺少 Location 头".into(),
            };
        };
        let loc_trimmed = loc_raw.trim();
        if loc_trimmed.starts_with('/') {
            let lower_path = loc_trimmed
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let kind = if lower_path.contains("/sorry") {
                "challenge_redirect"
            } else {
                "relative_redirect"
            };
            return GoogleRegionSignal {
                state: "unknown",
                kind,
                observed_country: None,
                domain_redirect: None,
                http_status: Some(status),
                reason: "Google 返回相对路径重定向或风控拦截，无法确认地区".into(),
            };
        }
        let Some((host, path)) = extract_redirect_host(loc_trimmed) else {
            return GoogleRegionSignal {
                state: "unknown",
                kind: "invalid_location",
                observed_country: None,
                domain_redirect: None,
                http_status: Some(status),
                reason: "Google Location 头格式无效".into(),
            };
        };
        if path.starts_with("/sorry") {
            return GoogleRegionSignal {
                state: "unknown",
                kind: "challenge_redirect",
                observed_country: None,
                domain_redirect: Some(host),
                http_status: Some(status),
                reason: "Google 返回 /sorry 风控页，无法确认地区".into(),
            };
        }
        if let Some(country) = google_host_to_country(&host) {
            return GoogleRegionSignal {
                state: "observed",
                kind: "redirect_cctld",
                observed_country: Some(country),
                domain_redirect: Some(host),
                http_status: Some(status),
                reason: "已通过 Google 重定向域名识别地区信号".into(),
            };
        }
        if let Some(country) = header_country_hint(headers) {
            return GoogleRegionSignal {
                state: "observed",
                kind: "redirect_header_hint",
                observed_country: Some(country),
                domain_redirect: Some(host),
                http_status: Some(status),
                reason: "已通过 Google 响应地区头识别地区信号".into(),
            };
        }
        return GoogleRegionSignal {
            state: "unknown",
            kind: "unrecognized_redirect_host",
            observed_country: None,
            domain_redirect: Some(host),
            http_status: Some(status),
            reason: "Google 重定向目标未包含可识别的国家域名".into(),
        };
    }

    // 2. Successful 200 OK response: inspect explicit region headers, Content-Location, or `.com` default.
    if status == 200 {
        if let Some(country) = header_country_hint(headers) {
            let domain = headers
                .get("content-location")
                .and_then(|v| v.to_str().ok())
                .and_then(extract_redirect_host)
                .map(|(h, _)| h)
                .or_else(|| Some(requested_host.to_ascii_lowercase()));
            return GoogleRegionSignal {
                state: "observed",
                kind: "response_header",
                observed_country: Some(country),
                domain_redirect: domain,
                http_status: Some(status),
                reason: "已通过 Google 响应头识别地区信号".into(),
            };
        }
        if let Some((host, _)) = headers
            .get("content-location")
            .and_then(|v| v.to_str().ok())
            .and_then(extract_redirect_host)
        {
            if let Some(country) = google_host_to_country(&host) {
                return GoogleRegionSignal {
                    state: "observed",
                    kind: "content_location_cctld",
                    observed_country: Some(country),
                    domain_redirect: Some(host),
                    http_status: Some(status),
                    reason: "已通过 Content-Location 识别 Google 地区信号".into(),
                };
            }
        }
        if let Some(country) = google_host_to_country(requested_host) {
            return GoogleRegionSignal {
                state: "observed",
                kind: "default_com_no_redirect",
                observed_country: Some(country),
                domain_redirect: Some(requested_host.to_ascii_lowercase()),
                http_status: Some(status),
                reason: "Google 返回 200 且未重定向至国家域名，默认识别为 .com (US)".into(),
            };
        }
        return GoogleRegionSignal {
            state: "unknown",
            kind: "missing_region_signal",
            observed_country: None,
            domain_redirect: None,
            http_status: Some(status),
            reason: "响应未包含有效的 Google 地区信号".into(),
        };
    }

    // 3. All other status codes (403, 429, 503, etc.) -> unknown (never silently clean).
    GoogleRegionSignal {
        state: "unknown",
        kind: "http_status",
        observed_country: None,
        domain_redirect: None,
        http_status: Some(status),
        reason: format!("Google 探测返回 HTTP {status}，无法确认地区"),
    }
}

/// Probe a Google endpoint over the provided TLS-verified, redirect-disabled `Client`.
/// Uses `HEAD` first (zero HTML body transferred), falling back to `GET` (dropping the
/// body unread) only on `405 Method Not Allowed`.
pub async fn probe_google_url(
    client: &Client,
    url: &str,
    requested_host: &str,
) -> (GoogleRegionSignal, u128) {
    let started = Instant::now();
    let op = async {
        let mut resp = match client.head(url).send().await {
            Ok(r) => r,
            Err(err) => {
                let diag = exit::network_error(err);
                let is_cert = diag["kind"].as_str() == Some("tls_certificate");
                return GoogleRegionSignal {
                    state: if is_cert { "unsafe" } else { "unknown" },
                    kind: if is_cert {
                        "tls_certificate"
                    } else if diag["kind"].as_str() == Some("timeout") {
                        "timeout"
                    } else {
                        "connect_or_tls"
                    },
                    observed_country: None,
                    domain_redirect: None,
                    http_status: None,
                    reason: diag["reason"]
                        .as_str()
                        .unwrap_or("Google 地区探测不可用")
                        .to_string(),
                };
            }
        };
        if resp.status().as_u16() == 405 {
            resp = match client.get(url).send().await {
                Ok(r) => r,
                Err(err) => {
                    let diag = exit::network_error(err);
                    let is_cert = diag["kind"].as_str() == Some("tls_certificate");
                    return GoogleRegionSignal {
                        state: if is_cert { "unsafe" } else { "unknown" },
                        kind: if is_cert {
                            "tls_certificate"
                        } else if diag["kind"].as_str() == Some("timeout") {
                            "timeout"
                        } else {
                            "connect_or_tls"
                        },
                        observed_country: None,
                        domain_redirect: None,
                        http_status: None,
                        reason: diag["reason"]
                            .as_str()
                            .unwrap_or("Google 地区探测不可用")
                            .to_string(),
                    };
                }
            };
        }
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        // Explicitly drop response without reading or logging HTML body or cookies.
        drop(resp);
        parse_google_signal(status, &headers, requested_host)
    };
    let signal = match tokio::time::timeout(Duration::from_secs(GOOGLE_PROBE_TIMEOUT_SECS), op)
        .await
    {
        Ok(sig) => sig,
        Err(_) => GoogleRegionSignal {
            state: "unknown",
            kind: "timeout",
            observed_country: None,
            domain_redirect: None,
            http_status: None,
            reason: "Google 地区探测超过 8 秒上限".into(),
        },
    };
    (signal, started.elapsed().as_millis())
}

/// Compute structured multi-source geo-drift report comparing Google's region signal
/// against Cloudflare trace / IPinfo / Mullvad exit sources and an optional expected country.
pub fn evaluate_multi_source_diff(
    google: &GoogleRegionSignal,
    google_elapsed_ms: u128,
    exit_sources: &[Value],
    expected_country: Option<&str>,
) -> Value {
    let expected = expected_country.and_then(normalize_country_code);
    let mut sources_map = serde_json::Map::new();
    let mut exit_countries: BTreeSet<String> = BTreeSet::new();
    let mut country_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut observed_ips: BTreeSet<String> = BTreeSet::new();
    let mut any_exit_unsafe_tls = false;
    let mut any_exit_domestic_or_private = false;

    for entry in exit_sources {
        let name = entry["source"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        let state = entry["state"].as_str().unwrap_or("unavailable");
        let kind = entry["kind"].as_str().unwrap_or("unknown");
        if kind == "tls_certificate" {
            any_exit_unsafe_tls = true;
        }
        if state == "unsafe" && kind != "tls_certificate" {
            any_exit_domestic_or_private = true;
        }
        let raw_country = entry["country"].as_str();
        let norm_country = raw_country.and_then(normalize_country_code);
        let ip = entry["ip"].as_str().map(ToString::to_string);
        if let Some(ref addr) = ip {
            if addr.parse::<std::net::IpAddr>().is_ok() {
                observed_ips.insert(addr.clone());
            }
        }
        if let Some(ref cc) = norm_country {
            exit_countries.insert(cc.clone());
            *country_counts.entry(cc.clone()).or_insert(0) += 1;
        }
        sources_map.insert(
            name,
            json!({
                "state": state,
                "kind": kind,
                "ip": ip,
                "country": norm_country,
                "city": entry["city"].as_str().filter(|s| !s.is_empty()),
                "http": entry["http"],
                "elapsed_ms": entry["elapsed_ms"],
            }),
        );
    }

    sources_map.insert(
        "Google".to_string(),
        json!({
            "state": google.state,
            "kind": google.kind,
            "country": google.observed_country,
            "domain_redirect": google.domain_redirect,
            "http": google.http_status,
            "elapsed_ms": google_elapsed_ms,
        }),
    );

    let consensus_country = country_counts
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        .map(|(cc, _)| cc.clone());

    let egress_ip = if observed_ips.len() == 1 {
        observed_ips.iter().next().cloned()
    } else {
        None
    };

    let mut disagreements: Vec<String> = Vec::new();
    let mut drift_detected = false;

    if google.state == "unsafe" || any_exit_unsafe_tls {
        disagreements.push("tls_certificate_verification_failed".to_string());
    }
    if any_exit_domestic_or_private {
        disagreements.push("exit_source_reported_domestic_or_non_public_ip".to_string());
        drift_detected = true;
    }
    if exit_countries.len() > 1 {
        disagreements.push(format!(
            "exit_sources_disagree:{}",
            exit_countries.iter().cloned().collect::<Vec<_>>().join(",")
        ));
        drift_detected = true;
    }
    if observed_ips.len() > 1 {
        disagreements.push("exit_sources_observed_multiple_ips".to_string());
    }

    if let Some(ref g_cc) = google.observed_country {
        // Explicit HK/CN Google geo-drift ("送中") check unless explicitly expected.
        let google_hk_cn = matches!(g_cc.as_str(), "HK" | "CN");
        let expected_allows_g = expected.as_deref() == Some(g_cc.as_str());
        if google_hk_cn && !expected_allows_g {
            drift_detected = true;
            disagreements.push(format!("google_geo_drift_hk_cn:{g_cc}"));
        }
        if let Some(ref exp) = expected {
            if g_cc != exp {
                drift_detected = true;
                disagreements.push(format!("google_mismatch_expected:{g_cc}!={exp}"));
            }
        }
        for exit_cc in &exit_countries {
            if exit_cc != g_cc {
                drift_detected = true;
                disagreements.push(format!("google_mismatch_exit:{g_cc}!={exit_cc}"));
            }
        }
    }

    if let Some(ref exp) = expected {
        for exit_cc in &exit_countries {
            if exit_cc != exp {
                drift_detected = true;
                disagreements.push(format!("exit_mismatch_expected:{exit_cc}!={exp}"));
            }
        }
    }

    let google_known = google.state == "observed" && google.observed_country.is_some();
    let exit_known = !exit_countries.is_empty();

    let (ok, status, recommended_action) = if google.state == "unsafe" || any_exit_unsafe_tls {
        (false, "unsafe", "abort_and_inspect_tls_integrity")
    } else if drift_detected {
        let action = if google
            .observed_country
            .as_deref()
            .is_some_and(|cc| matches!(cc, "HK" | "CN"))
            || disagreements
                .iter()
                .any(|d| d.starts_with("google_mismatch_"))
        {
            "quarantine_ip_and_submit_geo_correction"
        } else if disagreements
            .iter()
            .any(|d| d.starts_with("exit_mismatch_expected:"))
        {
            "rotate_exit_ip_to_expected_country"
        } else {
            "verify_egress_ip_and_check_geo_databases"
        };
        (false, "drifted", action)
    } else if !google_known || !exit_known {
        (false, "unknown", "retry_probe_or_check_egress")
    } else {
        (true, "clean", "none")
    };

    json!({
        "ok": ok,
        "status": status,
        "google_observed_country": google.observed_country,
        "google_domain_redirect": google.domain_redirect,
        "expected_country": expected,
        "consensus_country": consensus_country,
        "egress_ip": egress_ip,
        "sources": Value::Object(sources_map),
        "drift_detected": drift_detected,
        "disagreements": disagreements,
        "recommended_action": recommended_action,
        "checked_at": vpn::now(),
        "backend": "rust"
    })
}

/// Strict loopback gateway port validator for `geo-drift`.
/// Rejects privileged ports (`< 1024`) and reserved upstream ports (`7893`, `17893`).
pub fn geo_drift_port_allowed(port: u16) -> bool {
    port >= 1024 && net::gateway_port_allowed(port)
}

/// Validate a `--proxy` CLI argument.
/// Strictly restricts to loopback `http://127.0.0.1:<port>` (or `http://[::1]:<port>`)
/// with ZERO embedded credentials (credentials MUST be passed over stdin JSON)
/// and enforces `geo_drift_port_allowed(port)` (`>= 1024` and not `7893`/`17893`).
pub fn parse_loopback_proxy_arg(raw: &str) -> net::Result<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("无效代理地址".into());
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or("仅支持本地回环 http:// 代理地址")?;
    let rest = rest.trim_end_matches('/');
    if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err("代理地址不得包含凭据或路径，请通过 stdin JSON 传递凭据".into());
    }
    let port_str = if let Some(p) = rest.strip_prefix("127.0.0.1:") {
        p
    } else if let Some(p) = rest.strip_prefix("[::1]:") {
        p
    } else {
        return Err("仅允许本地回环代理 127.0.0.1 或 [::1]".into());
    };
    let port: u16 = port_str.parse().map_err(|_| "无效代理端口")?;
    if !geo_drift_port_allowed(port) {
        return Err("无效代理端口：仅允许非特权应用网关端口 (>=1024 且非 7893/17893)".into());
    }
    Ok(port)
}

/// Parse optional JSON options from stdin for `geo-drift`:
/// `{ "internal_port": <u16>, "proxy_auth": { "user": "...", "pass": "..." }, "expected_country": "US" }`
pub fn parse_stdin_options(bytes: &[u8], app_port: u16) -> net::Result<GeoDriftStdinOptions> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(GeoDriftStdinOptions {
            internal_port: None,
            proxy_auth: None,
            expected_country: None,
        });
    }
    let input: Value = serde_json::from_slice(bytes).map_err(|_| "geo-drift 输入 JSON 无效")?;
    let Some(obj) = input.as_object() else {
        return Err("geo-drift 输入必须为 JSON 对象".into());
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "internal_port" | "proxy_auth" | "expected_country"
        ) {
            return Err("geo-drift 输入包含未知字段".into());
        }
    }
    let proxy_auth = net::ProxyAuth::from_json(&input["proxy_auth"])?;
    let internal_port = net::parse_internal_port(&input["internal_port"], app_port)?;
    if let Some(ip) = internal_port {
        if !geo_drift_port_allowed(ip) {
            return Err("无效内部网关端口".into());
        }
    }
    if internal_port.is_some() && proxy_auth.is_none() {
        return Err("内部代理端口需要认证凭据".into());
    }
    let expected_country = match input.get("expected_country") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(
                    normalize_country_code(trimmed)
                        .ok_or("expected_country 不是有效的国家代码")?,
                )
            }
        }
        Some(_) => return Err("expected_country 必须为字符串".into()),
    };
    Ok(GeoDriftStdinOptions {
        internal_port,
        proxy_auth,
        expected_country,
    })
}

pub fn failure(reason: &str) -> Value {
    json!({
        "ok": false,
        "status": "error",
        "google_observed_country": Value::Null,
        "google_domain_redirect": Value::Null,
        "sources": {},
        "drift_detected": false,
        "disagreements": [],
        "recommended_action": "check_proxy_and_retry",
        "reason": reason,
        "checked_at": vpn::now(),
        "backend": "rust"
    })
}

pub async fn run_with_client(
    client: &Client,
    expected_country: Option<&str>,
) -> Value {
    let ((google_signal, google_ms), exit_sources) = tokio::join!(
        probe_google_url(client, GOOGLE_PROBE_URL, GOOGLE_PROBE_HOST),
        exit::query_all_sources(client)
    );
    evaluate_multi_source_diff(&google_signal, google_ms, &exit_sources, expected_country)
}

pub async fn run(
    port: u16,
    internal_port: Option<u16>,
    proxy_auth: Option<&net::ProxyAuth>,
    expected_country: Option<&str>,
) -> Value {
    let target_port = internal_port.unwrap_or(port);
    if !geo_drift_port_allowed(target_port) {
        return failure("代理端口无效：仅允许非特权应用网关端口 (>=1024 且非 7893/17893)");
    }
    let client = match net::client_with_auth(target_port, 4, 8, proxy_auth) {
        Ok(c) => c,
        Err(reason) => return failure(&reason),
    };
    run_with_client(&client, expected_country).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderName, HeaderValue};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn headers_from(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for &(k, v) in pairs {
            map.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        map
    }

    #[test]
    fn parses_google_redirect_cctlds_and_default_com() {
        let hk = parse_google_signal(
            302,
            &headers_from(&[("location", "https://www.google.com.hk/?gws_rd=ssl&secret=123")]),
            "www.google.com",
        );
        assert_eq!(hk.state, "observed");
        assert_eq!(hk.observed_country.as_deref(), Some("HK"));
        assert_eq!(hk.domain_redirect.as_deref(), Some("www.google.com.hk"));

        let cn = parse_google_signal(
            302,
            &headers_from(&[("location", "https://www.google.cn/webhp")]),
            "www.google.com",
        );
        assert_eq!(cn.state, "observed");
        assert_eq!(cn.observed_country.as_deref(), Some("CN"));
        assert_eq!(cn.domain_redirect.as_deref(), Some("www.google.cn"));

        let jp = parse_google_signal(
            302,
            &headers_from(&[("location", "https://www.google.co.jp/")]),
            "www.google.com",
        );
        assert_eq!(jp.state, "observed");
        assert_eq!(jp.observed_country.as_deref(), Some("JP"));
        assert_eq!(jp.domain_redirect.as_deref(), Some("www.google.co.jp"));

        let uk = parse_google_signal(
            302,
            &headers_from(&[("location", "https://www.google.co.uk/")]),
            "www.google.com",
        );
        assert_eq!(uk.observed_country.as_deref(), Some("GB"));

        let com_default = parse_google_signal(200, &HeaderMap::new(), "www.google.com");
        assert_eq!(com_default.state, "observed");
        assert_eq!(com_default.kind, "default_com_no_redirect");
        assert_eq!(com_default.observed_country.as_deref(), Some("US"));
        assert_eq!(
            com_default.domain_redirect.as_deref(),
            Some("www.google.com")
        );
    }

    #[test]
    fn parses_region_headers_and_rejects_invalid_or_missing_or_challenge() {
        let header_hk = parse_google_signal(
            200,
            &headers_from(&[("x-geo-country", "hk")]),
            "www.google.com",
        );
        assert_eq!(header_hk.state, "observed");
        assert_eq!(header_hk.observed_country.as_deref(), Some("HK"));

        let missing_loc = parse_google_signal(302, &HeaderMap::new(), "www.google.com");
        assert_eq!(missing_loc.state, "unknown");
        assert_eq!(missing_loc.observed_country, None);

        let sorry_rel = parse_google_signal(
            302,
            &headers_from(&[("location", "/sorry/index?continue=https://www.google.com/")]),
            "www.google.com",
        );
        assert_eq!(sorry_rel.state, "unknown");
        assert_eq!(sorry_rel.kind, "challenge_redirect");
        assert_eq!(sorry_rel.observed_country, None);

        let sorry_abs = parse_google_signal(
            302,
            &headers_from(&[("location", "https://sorry.google.com/sorry/index")]),
            "www.google.com",
        );
        assert_eq!(sorry_abs.state, "unknown");
        assert_eq!(sorry_abs.observed_country, None);

        let userinfo = parse_google_signal(
            302,
            &headers_from(&[("location", "https://user:pass@www.google.com.hk/")]),
            "www.google.com",
        );
        assert_eq!(userinfo.state, "unknown");
        assert_eq!(userinfo.kind, "invalid_location");

        let rate_limited = parse_google_signal(429, &HeaderMap::new(), "www.google.com");
        assert_eq!(rate_limited.state, "unknown");
        assert_eq!(rate_limited.observed_country, None);
    }

    #[test]
    fn multi_source_diff_detects_hk_drift_disagreement_and_unknown_never_clean() {
        let exit_us = vec![
            json!({"source":"Cloudflare (Claude)","state":"safe","kind":"verified_response","ip":"198.51.100.10","country":"US","city":"","http":200,"elapsed_ms":30}),
            json!({"source":"IPinfo","state":"safe","kind":"verified_response","ip":"198.51.100.10","country":"US","city":"Los Angeles","http":200,"elapsed_ms":40}),
            json!({"source":"Mullvad","state":"safe","kind":"verified_response","ip":"198.51.100.10","country":"United States","city":"Los Angeles","http":200,"elapsed_ms":50}),
        ];

        // 1. Clean US match across all 4 sources.
        let google_us = parse_google_signal(200, &HeaderMap::new(), "www.google.com");
        let clean = evaluate_multi_source_diff(&google_us, 25, &exit_us, Some("US"));
        assert_eq!(clean["ok"], true);
        assert_eq!(clean["status"], "clean");
        assert_eq!(clean["drift_detected"], false);
        assert_eq!(clean["google_observed_country"], "US");
        assert_eq!(clean["consensus_country"], "US");
        assert_eq!(clean["recommended_action"], "none");

        // 2. Classic Google ".hk" geo-drift while IPinfo/Cloudflare/Mullvad say US.
        let google_hk = parse_google_signal(
            302,
            &headers_from(&[("location", "https://www.google.com.hk/?gfe_rd=cr")]),
            "www.google.com",
        );
        let drifted = evaluate_multi_source_diff(&google_hk, 22, &exit_us, Some("US"));
        assert_eq!(drifted["ok"], false);
        assert_eq!(drifted["status"], "drifted");
        assert_eq!(drifted["drift_detected"], true);
        assert_eq!(drifted["google_observed_country"], "HK");
        assert_eq!(drifted["google_domain_redirect"], "www.google.com.hk");
        assert_eq!(
            drifted["recommended_action"],
            "quarantine_ip_and_submit_geo_correction"
        );

        // 3. Google unknown (timeout/429) must NEVER be silently marked clean!
        let google_unknown = parse_google_signal(429, &HeaderMap::new(), "www.google.com");
        let unknown = evaluate_multi_source_diff(&google_unknown, 100, &exit_us, Some("US"));
        assert_eq!(unknown["ok"], false);
        assert_eq!(unknown["status"], "unknown");
        assert_eq!(unknown["google_observed_country"], Value::Null);
        assert_eq!(unknown["recommended_action"], "retry_probe_or_check_egress");

        // 4. Multi-source disagreement among exit providers (IPinfo says US, Mullvad says JP).
        let exit_mixed = vec![
            json!({"source":"IPinfo","state":"safe","kind":"verified_response","ip":"198.51.100.10","country":"US","city":"LA","http":200,"elapsed_ms":40}),
            json!({"source":"Mullvad","state":"safe","kind":"verified_response","ip":"198.51.100.10","country":"Japan","city":"Tokyo","http":200,"elapsed_ms":50}),
        ];
        let mixed = evaluate_multi_source_diff(&google_us, 20, &exit_mixed, None);
        assert_eq!(mixed["ok"], false);
        assert_eq!(mixed["drift_detected"], true);
    }

    #[test]
    fn proxy_arg_and_stdin_options_enforce_loopback_and_no_cli_credentials() {
        assert_eq!(
            parse_loopback_proxy_arg("http://127.0.0.1:55065").unwrap(),
            55065
        );
        assert_eq!(
            parse_loopback_proxy_arg("http://[::1]:18080/").unwrap(),
            18080
        );
        for bad in [
            "https://127.0.0.1:55065",
            "http://user:pass@127.0.0.1:55065",
            "http://example.com:8080",
            "http://127.0.0.1:0",
            "http://127.0.0.1:80",
            "http://127.0.0.1:1023",
            "http://127.0.0.1:7893",
            "http://127.0.0.1:17893",
            "http://127.0.0.1:55065/path",
        ] {
            assert!(parse_loopback_proxy_arg(bad).is_err(), "expected err for {bad}");
        }
        assert!(geo_drift_port_allowed(55065));
        for bad_port in [0u16, 80, 443, 1023, net::UPSTREAM, net::MANAGED_UPSTREAM] {
            assert!(!geo_drift_port_allowed(bad_port));
        }

        let opts = parse_stdin_options(
            br#"{"internal_port":55123,"proxy_auth":{"user":"slot1","pass":"secret-123"},"expected_country":"us"}"#,
            55065,
        )
        .unwrap();
        assert_eq!(opts.internal_port, Some(55123));
        assert_eq!(opts.expected_country.as_deref(), Some("US"));
        assert!(opts.proxy_auth.is_some());

        // Auth without internal_port is allowed (direct slot listener auth).
        let direct_auth = parse_stdin_options(
            br#"{"proxy_auth":{"user":"slot1","pass":"secret-123"}}"#,
            55065,
        )
        .unwrap();
        assert_eq!(direct_auth.internal_port, None);
        assert!(direct_auth.proxy_auth.is_some());

        // Unknown fields or invalid expected country are rejected fail-closed.
        assert!(parse_stdin_options(br#"{"unknown":true}"#, 55065).is_err());
        assert!(parse_stdin_options(br#"{"expected_country":"XX"}"#, 55065).is_err());
    }

    #[tokio::test]
    async fn loopback_probe_never_follows_redirect_and_strips_cookies_and_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = concat!(
                "HTTP/1.1 302 Found\r\n",
                "Location: https://www.google.com.hk/?gws_rd=cr&token=SUPER_SECRET\r\n",
                "Set-Cookie: NID=SECRET_COOKIE_VALUE; HttpOnly\r\n",
                "Content-Length: 25\r\n",
                "\r\n",
                "<html>SECRET_BODY</html>\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let url = format!("http://{addr}/");
        let (signal, elapsed) = probe_google_url(&client, &url, "www.google.com").await;
        server.await.unwrap();

        assert_eq!(signal.state, "observed");
        assert_eq!(signal.observed_country.as_deref(), Some("HK"));
        assert_eq!(signal.domain_redirect.as_deref(), Some("www.google.com.hk"));

        let report = evaluate_multi_source_diff(&signal, elapsed, &[], Some("US"));
        let serialized = report.to_string();
        assert!(!serialized.contains("SUPER_SECRET"));
        assert!(!serialized.contains("SECRET_COOKIE_VALUE"));
        assert!(!serialized.contains("SECRET_BODY"));
        assert_eq!(report["ok"], false);
        assert_eq!(report["drift_detected"], true);
    }

    #[tokio::test]
    async fn loopback_multi_source_end_to_end_compares_google_vs_exit_sources() {
        let g_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ipinfo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mullvad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let g_url = format!("http://{}/", g_listener.local_addr().unwrap());
        let cf_url = format!("http://{}/", cf_listener.local_addr().unwrap());
        let ipinfo_url = format!("http://{}/", ipinfo_listener.local_addr().unwrap());
        let mullvad_url = format!("http://{}/", mullvad_listener.local_addr().unwrap());

        let s_g = tokio::spawn(async move {
            let (mut sock, _) = g_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: https://www.google.com.hk/\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let s_cf = tokio::spawn(async move {
            let (mut sock, _) = cf_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = "ip=1.1.1.1\nloc=US\n";
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });
        let s_ipinfo = tokio::spawn(async move {
            let (mut sock, _) = ipinfo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"ip":"1.1.1.1","country":"US","city":"Los Angeles"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });
        let s_mullvad = tokio::spawn(async move {
            let (mut sock, _) = mullvad_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"ip":"1.1.1.1","country":"United States","city":"Los Angeles"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();

        let custom_sources = [
            ("Cloudflare (Claude)", cf_url.as_str()),
            ("IPinfo", ipinfo_url.as_str()),
            ("Mullvad", mullvad_url.as_str()),
        ];
        let ((g_sig, g_ms), exit_sources) = tokio::join!(
            probe_google_url(&client, &g_url, "www.google.com"),
            exit::query_all_custom(&client, &custom_sources)
        );
        let _ = tokio::join!(s_g, s_cf, s_ipinfo, s_mullvad);

        let report = evaluate_multi_source_diff(&g_sig, g_ms, &exit_sources, Some("US"));
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "drifted");
        assert_eq!(report["drift_detected"], true);
        assert_eq!(report["google_observed_country"], "HK");
        assert_eq!(report["consensus_country"], "US");
        assert_eq!(report["egress_ip"], "1.1.1.1");
        assert_eq!(
            report["recommended_action"],
            "quarantine_ip_and_submit_geo_correction"
        );
        assert_eq!(report["sources"]["Cloudflare (Claude)"]["country"], "US");
        assert_eq!(report["sources"]["IPinfo"]["country"], "US");
        assert_eq!(report["sources"]["Mullvad"]["country"], "US");
        assert_eq!(report["sources"]["Google"]["country"], "HK");
    }
}

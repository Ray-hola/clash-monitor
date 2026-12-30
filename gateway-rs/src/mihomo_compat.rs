//! Mihomo / Clash YAML -> Native Airlock [`CoreProfile`] compatibility bridge.
//!
//! Security & fail-closed invariants:
//! - Reuses [`crate::yaml_import::parse_yaml_bytes_canonical`] (linear-time
//!   Billion-Laughs pre-scanner, duplicate-key rejection, tag rejection, BOM/NUL
//!   rejection, `#![forbid(unsafe_code)]`, 512 KiB input cap).
//! - Translates supported node types directly into pure-Rust Airlock outbound
//!   drivers (`vless` TLS/WS, `trojan` TLS, `socks5` plain/TLS, `http` plain/TLS).
//! - Synthesizes `dialer-proxy` chains (`2..=4` hops) into native
//!   [`ChainRouteConfig`] routes, rejecting cycles, missing references,
//!   unsupported upstream hops, and chains exceeding 4 hops fail-closed.
//! - NEVER downgrades TLS: strictly skips/rejects `skip-cert-verify: true`,
//!   plaintext `vless`/`trojan`, `reality-opts` (not yet implemented), and
//!   unsupported transports (`grpc`, `h2`, `ss`, `ssr`, `vmess`, `hysteria2`,
//!   `tuic`, `wireguard`, `direct`, `reject`) with honest zero-secret diagnostics.
//! - Zero UUIDs, passwords, or auth tokens ever appear in [`MihomoSkippedNode`],
//!   [`MihomoImportSummary`], or error messages.

#![forbid(unsafe_code)]

use crate::hysteria2::{parse_bandwidth_mbps, Hysteria2NodeConfig};
use crate::outbound::{CoreNodeConfig, CoreNodeSummary, CoreProfile, TrojanNodeConfig};
use crate::reality::RealityConfig;
use crate::shadowsocks::ShadowsocksNodeConfig;
use crate::tuic::TuicNodeConfig;
use crate::vless::{VlessNodeConfig, VlessTransport};
use crate::vmess::{VmessNodeConfig, VmessTransport};
use crate::yaml_import::{
    parse_yaml_bytes_canonical, DEFAULT_BUILTIN_MAX_ALIASES_EXPANDED, MAX_IMPORT_INPUT_BYTES,
};
use cm_proto::chain::{
    ChainHopConfig, ChainRouteConfig, Hysteria2HopConfig, ShadowsocksHopConfig, TrojanHopConfig,
    TuicHopConfig, VmessHopConfig, MAX_CHAIN_HOPS, MIN_CHAIN_HOPS,
};
use cm_proto::uri::{HttpProxyNodeConfig, Socks5NodeConfig};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

/// Redacted per-node skip diagnostic emitted during Mihomo YAML translation.
/// Guaranteed to contain zero credentials, UUIDs, or passwords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoSkippedNode {
    pub name: String,
    pub kind: String,
    pub reason: String,
}

/// Zero-secret summary safe for Console v2 RPC responses and UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoImportSummary {
    pub digest_v2: String,
    pub node_count: usize,
    pub chain_count: usize,
    pub skipped_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    pub nodes: Vec<CoreNodeSummary>,
    pub skipped: Vec<MihomoSkippedNode>,
}

/// Full parsed result returned by [`parse_mihomo_yaml_to_core_profile`].
#[derive(Debug, Clone)]
pub struct MihomoImportReport {
    pub profile: CoreProfile,
    pub imported_count: usize,
    pub chain_count: usize,
    pub skipped_count: usize,
    pub skipped: Vec<MihomoSkippedNode>,
}

impl MihomoImportReport {
    /// Convert into a strictly zero-secret RPC/UI summary.
    pub fn summary(&self) -> MihomoImportSummary {
        let prof = self.profile.summary();
        MihomoImportSummary {
            digest_v2: prof.digest_v2,
            node_count: prof.nodes.len(),
            chain_count: self.chain_count,
            skipped_count: self.skipped_count,
            active_node: prof.active_node,
            nodes: prof.nodes,
            skipped: self.skipped.clone(),
        }
    }
}

/// Heuristic detector distinguishing Mihomo/Clash YAML documents from JSON
/// profiles or newline-delimited proxy URIs.
pub fn looks_like_mihomo_yaml(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with('[') {
        return false;
    }
    let first_non_comment = trimmed
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'));
    if let Some(first) = first_non_comment {
        if first.contains("://") && !first.starts_with("proxies:") {
            return false;
        }
    }
    trimmed.lines().any(|line| {
        let no_bom = line.trim_start_matches('\u{feff}');
        let s = no_bom.trim_start();
        if s.starts_with('#') {
            return false;
        }
        // Top-level `proxies:` key
        no_bom.starts_with("proxies:")
            || no_bom.starts_with("proxies :")
            || s == "proxies:"
    })
}

fn opt_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn opt_bool(obj: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("字段 {key} 必须是布尔值")),
    }
}

fn req_port(obj: &Map<String, Value>) -> Result<u16, String> {
    let val = obj
        .get("port")
        .ok_or_else(|| "缺少 port 字段".to_string())?;
    let n = val
        .as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        .ok_or_else(|| "port 必须是 1..=65535 的整数".to_string())?;
    if n == 0 || n > u16::MAX as u64 {
        return Err("port 必须在 1..=65535 范围内".into());
    }
    Ok(n as u16)
}

fn sanitize_node_name(raw: Option<&str>, fallback: &str) -> String {
    let candidate = raw.unwrap_or(fallback).trim();
    if candidate.is_empty() {
        return fallback.to_string();
    }
    let cleaned: String = candidate
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if cleaned.trim().is_empty() {
        fallback.to_string()
    } else {
        cleaned.trim().to_string()
    }
}

fn sanitize_chain_id(raw_name: &str, idx: usize) -> String {
    let mut slug: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let slug = slug.trim_matches('-');
    let base = if slug.is_empty() {
        format!("chain-{idx}")
    } else {
        format!("mihomo-{slug}")
    };
    let mut out: String = base.chars().take(58).collect();
    if out.is_empty() {
        out = format!("chain-{idx}");
    }
    out
}

fn convert_vless(name: &str, obj: &Map<String, Value>) -> Result<(CoreNodeConfig, ChainHopConfig), String> {
    if opt_bool(obj, "skip-cert-verify")?.unwrap_or(false) {
        return Err("安全策略拒绝：skip-cert-verify=true 已被禁止".into());
    }
    if !opt_bool(obj, "tls")?.unwrap_or(false) {
        return Err("安全策略拒绝：VLESS 必须启用 tls: true".into());
    }
    let reality = if let Some(ro) = obj.get("reality-opts").and_then(Value::as_object) {
        let public_key = opt_str(ro, "public-key")
            .ok_or_else(|| "reality-opts 缺少 public-key".to_string())?
            .to_string();
        let short_id = opt_str(ro, "short-id").unwrap_or("").to_ascii_lowercase();
        let fingerprint = opt_str(obj, "client-fingerprint")
            .or_else(|| opt_str(obj, "fingerprint"))
            .map(str::to_string);
        Some(RealityConfig {
            public_key,
            short_id,
            fingerprint,
        })
    } else if obj.get("reality-opts").is_some_and(|v| !v.is_null()) {
        return Err("reality-opts 必须是映射对象".into());
    } else {
        None
    };
    let server = opt_str(obj, "server")
        .ok_or_else(|| "缺少 server 字段".to_string())?
        .to_string();
    let port = req_port(obj)?;
    let uuid = opt_str(obj, "uuid")
        .ok_or_else(|| "缺少 uuid 字段".to_string())?
        .to_ascii_lowercase();
    let sni = opt_str(obj, "servername")
        .or_else(|| opt_str(obj, "sni"))
        .unwrap_or(&server)
        .to_string();
    let network = opt_str(obj, "network").unwrap_or("tcp").to_ascii_lowercase();
    let flow = opt_str(obj, "flow").map(str::to_string);

    let (transport, ws_path, ws_host, grpc_service_name, h2_path, h2_host) = match network.as_str() {
        "tcp" => (VlessTransport::Tcp, None, None, None, None, None),
        "ws" => {
            let ws_opts = obj.get("ws-opts").and_then(Value::as_object);
            let path = ws_opts
                .and_then(|w| opt_str(w, "path"))
                .unwrap_or("/")
                .to_string();
            let host = ws_opts
                .and_then(|w| w.get("headers"))
                .and_then(Value::as_object)
                .and_then(|h| opt_str(h, "Host").or_else(|| opt_str(h, "host")))
                .map(str::to_string);
            (
                VlessTransport::Ws {
                    path: path.clone(),
                    host: host.clone(),
                },
                Some(path),
                host,
                None,
                None,
                None,
            )
        }
        "grpc" => {
            let grpc_opts = obj.get("grpc-opts").and_then(Value::as_object);
            let svc = grpc_opts
                .and_then(|g| opt_str(g, "grpc-service-name"))
                .unwrap_or("GunService")
                .to_string();
            let authority = grpc_opts
                .and_then(|g| opt_str(g, "authority"))
                .map(str::to_string);
            (
                VlessTransport::Grpc {
                    service_name: svc.clone(),
                    authority,
                },
                None,
                None,
                Some(svc),
                None,
                None,
            )
        }
        "h2" | "http" => {
            let h2_opts = obj
                .get("h2-opts")
                .or_else(|| obj.get("http-opts"))
                .and_then(Value::as_object);
            let path = h2_opts
                .and_then(|w| opt_str(w, "path"))
                .unwrap_or("/")
                .to_string();
            let host = h2_opts.and_then(|w| match w.get("host") {
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .find_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
                    .map(str::to_string),
                _ => None,
            });
            (
                VlessTransport::H2 {
                    path: path.clone(),
                    host: host.clone(),
                },
                None,
                None,
                None,
                Some(path),
                host,
            )
        }
        other => {
            return Err(format!(
                "暂不支持 VLESS network={other}（当前支持 tcp / ws / grpc / h2），已安全跳过"
            ));
        }
    };

    let (reality_public_key, reality_short_id) = match &reality {
        Some(r) => (
            Some(r.public_key.clone()),
            (!r.short_id.is_empty()).then(|| r.short_id.clone()),
        ),
        None => (None, None),
    };

    let node = VlessNodeConfig {
        name: name.to_string(),
        server: server.clone(),
        port,
        uuid: uuid.clone(),
        sni: sni.clone(),
        alpn: Vec::new(),
        spki_sha256: None,
        transport,
        reality,
        flow: flow.clone(),
    };
    node.validate()?;

    let hop = ChainHopConfig::Vless(cm_proto::chain::VlessHopConfig {
        name: name.to_string(),
        server,
        port,
        uuid,
        sni,
        ws_path,
        ws_host,
        grpc_service_name,
        h2_path,
        h2_host,
        reality_public_key,
        reality_short_id,
        flow,
        spki_sha256: None,
        allow_insecure: false,
    });
    hop.validate().map_err(|e| e.to_string())?;
    Ok((CoreNodeConfig::VlessTls(node), hop))
}

fn opt_bandwidth(obj: &Map<String, Value>, key: &str) -> Option<u64> {
    match obj.get(key) {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => parse_bandwidth_mbps(s),
        _ => None,
    }
}

fn convert_hysteria2(
    name: &str,
    obj: &Map<String, Value>,
) -> Result<(CoreNodeConfig, ChainHopConfig), String> {
    if opt_bool(obj, "skip-cert-verify")?.unwrap_or(false) {
        return Err("安全策略拒绝：skip-cert-verify=true 已被禁止".into());
    }
    let server = opt_str(obj, "server")
        .ok_or_else(|| "缺少 server 字段".to_string())?
        .to_string();
    let port = req_port(obj)?;
    let password = opt_str(obj, "password")
        .ok_or_else(|| "缺少 password 字段".to_string())?
        .to_string();
    let sni = opt_str(obj, "sni")
        .or_else(|| opt_str(obj, "servername"))
        .unwrap_or(&server)
        .to_string();
    let obfs = opt_str(obj, "obfs")
        .filter(|s| !s.eq_ignore_ascii_case("none"))
        .map(|s| s.to_ascii_lowercase());
    let obfs_password = opt_str(obj, "obfs-password").map(str::to_string);
    let up_mbps = opt_bandwidth(obj, "up");
    let down_mbps = opt_bandwidth(obj, "down");

    let node = Hysteria2NodeConfig {
        name: name.to_string(),
        server: server.clone(),
        port,
        password: password.clone(),
        sni: sni.clone(),
        obfs: obfs.clone(),
        obfs_password: obfs_password.clone(),
        up_mbps,
        down_mbps,
        spki_sha256: None,
    };
    node.validate()?;

    let hop = ChainHopConfig::Hysteria2(Hysteria2HopConfig {
        name: name.to_string(),
        server,
        port,
        password,
        sni,
        obfs,
        obfs_password,
        up_mbps,
        down_mbps,
        spki_sha256: None,
        allow_insecure: false,
    });
    hop.validate().map_err(|e| e.to_string())?;
    Ok((CoreNodeConfig::Hysteria2(node), hop))
}

fn convert_trojan(name: &str, obj: &Map<String, Value>) -> Result<(CoreNodeConfig, ChainHopConfig), String> {
    if opt_bool(obj, "skip-cert-verify")?.unwrap_or(false) {
        return Err("安全策略拒绝：skip-cert-verify=true 已被禁止".into());
    }
    let server = opt_str(obj, "server")
        .ok_or_else(|| "缺少 server 字段".to_string())?
        .to_string();
    let port = req_port(obj)?;
    let password = opt_str(obj, "password")
        .ok_or_else(|| "缺少 password 字段".to_string())?
        .to_string();
    let sni = opt_str(obj, "sni")
        .or_else(|| opt_str(obj, "servername"))
        .unwrap_or(&server)
        .to_string();
    let network = opt_str(obj, "network").unwrap_or("tcp").to_ascii_lowercase();
    let (ws_path, ws_host, grpc_service_name) = match network.as_str() {
        "tcp" => (None, None, None),
        "ws" => {
            let ws_opts = obj.get("ws-opts").and_then(Value::as_object);
            let path = ws_opts
                .and_then(|w| opt_str(w, "path"))
                .unwrap_or("/")
                .to_string();
            let host = ws_opts
                .and_then(|w| w.get("headers"))
                .and_then(Value::as_object)
                .and_then(|h| opt_str(h, "Host").or_else(|| opt_str(h, "host")))
                .map(str::to_string);
            (Some(path), host, None)
        }
        "grpc" => {
            let grpc_opts = obj.get("grpc-opts").and_then(Value::as_object);
            let svc = grpc_opts
                .and_then(|g| opt_str(g, "grpc-service-name"))
                .unwrap_or("GunService")
                .to_string();
            (None, None, Some(svc))
        }
        other => {
            return Err(format!(
                "暂不支持 Trojan network={other}（当前支持 tcp / ws / grpc），已安全跳过"
            ));
        }
    };

    let node = TrojanNodeConfig {
        name: name.to_string(),
        server: server.clone(),
        port,
        sni: sni.clone(),
        password: password.clone(),
        ws_path: ws_path.clone(),
        ws_host: ws_host.clone(),
        grpc_service_name: grpc_service_name.clone(),
        spki_sha256: None,
    };
    node.validate()?;

    let hop = ChainHopConfig::Trojan(TrojanHopConfig {
        name: name.to_string(),
        server,
        port,
        sni,
        password,
        ws_path,
        ws_host,
        grpc_service_name,
        spki_sha256: None,
    });
    hop.validate().map_err(|e| e.to_string())?;
    Ok((CoreNodeConfig::TrojanTls(node), hop))
}

fn convert_tuic(name: &str, obj: &Map<String, Value>) -> Result<(CoreNodeConfig, ChainHopConfig), String> {
    if opt_bool(obj, "skip-cert-verify")?.unwrap_or(false) {
        return Err("安全策略拒绝：skip-cert-verify=true 已被禁止".into());
    }
    let server = opt_str(obj, "server")
        .ok_or_else(|| "缺少 server 字段".to_string())?
        .to_string();
    let port = req_port(obj)?;
    let uuid = opt_str(obj, "uuid")
        .ok_or_else(|| "缺少 uuid 字段".to_string())?
        .to_ascii_lowercase();
    let password = opt_str(obj, "password")
        .ok_or_else(|| "缺少 password 字段".to_string())?
        .to_string();
    let sni = opt_str(obj, "sni")
        .or_else(|| opt_str(obj, "servername"))
        .unwrap_or(&server)
        .to_string();
    let alpn = obj
        .get("alpn")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let node = TuicNodeConfig {
        name: name.to_string(),
        server: server.clone(),
        port,
        uuid: uuid.clone(),
        password: password.clone(),
        sni: sni.clone(),
        alpn: alpn.clone(),
        spki_sha256: None,
    };
    node.validate()?;
    let hop = ChainHopConfig::Tuic(TuicHopConfig {
        name: name.to_string(),
        server,
        port,
        uuid,
        password,
        sni,
        alpn,
        spki_sha256: None,
        allow_insecure: false,
    });
    hop.validate().map_err(|e| e.to_string())?;
    Ok((CoreNodeConfig::Tuic(node), hop))
}

fn convert_shadowsocks(
    name: &str,
    obj: &Map<String, Value>,
) -> Result<(CoreNodeConfig, ChainHopConfig), String> {
    let server = opt_str(obj, "server")
        .ok_or_else(|| "缺少 server 字段".to_string())?
        .to_string();
    let port = req_port(obj)?;
    let method = opt_str(obj, "cipher")
        .or_else(|| opt_str(obj, "method"))
        .ok_or_else(|| "缺少 cipher 字段".to_string())?
        .to_ascii_lowercase();
    let password = opt_str(obj, "password")
        .ok_or_else(|| "缺少 password 字段".to_string())?
        .to_string();
    let node = ShadowsocksNodeConfig {
        name: name.to_string(),
        server: server.clone(),
        port,
        method: method.clone(),
        password: password.clone(),
    };
    node.validate()?;
    let hop = ChainHopConfig::Shadowsocks(ShadowsocksHopConfig {
        name: name.to_string(),
        server,
        port,
        method,
        password,
    });
    hop.validate().map_err(|e| e.to_string())?;
    Ok((CoreNodeConfig::Shadowsocks(node), hop))
}

fn convert_vmess(
    name: &str,
    obj: &Map<String, Value>,
) -> Result<(CoreNodeConfig, ChainHopConfig), String> {
    if opt_bool(obj, "skip-cert-verify")?.unwrap_or(false) {
        return Err("安全策略拒绝：skip-cert-verify=true 已被禁止".into());
    }
    if !opt_bool(obj, "tls")?.unwrap_or(false) {
        return Err("安全策略拒绝：VMess 必须启用 tls: true".into());
    }
    let aid = obj
        .get("alterId")
        .or_else(|| obj.get("alter-id"))
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(0);
    if aid != 0 {
        return Err("安全策略拒绝：VMess 仅支持 AEAD（alterId: 0）".into());
    }
    let server = opt_str(obj, "server")
        .ok_or_else(|| "缺少 server 字段".to_string())?
        .to_string();
    let port = req_port(obj)?;
    let uuid = opt_str(obj, "uuid")
        .ok_or_else(|| "缺少 uuid 字段".to_string())?
        .to_ascii_lowercase();
    let sni = opt_str(obj, "servername")
        .or_else(|| opt_str(obj, "sni"))
        .unwrap_or(&server)
        .to_string();
    let cipher = opt_str(obj, "cipher").unwrap_or("aes-128-gcm").to_ascii_lowercase();
    let network = opt_str(obj, "network").unwrap_or("tcp").to_ascii_lowercase();
    let (transport, ws_path, ws_host, grpc_service_name) = match network.as_str() {
        "tcp" => (VmessTransport::Tcp, None, None, None),
        "ws" => {
            let ws_opts = obj.get("ws-opts").and_then(Value::as_object);
            let path = ws_opts
                .and_then(|w| opt_str(w, "path"))
                .unwrap_or("/")
                .to_string();
            let host = ws_opts
                .and_then(|w| w.get("headers"))
                .and_then(Value::as_object)
                .and_then(|h| opt_str(h, "Host").or_else(|| opt_str(h, "host")))
                .map(str::to_string);
            (
                VmessTransport::Ws {
                    path: path.clone(),
                    host: host.clone(),
                },
                Some(path),
                host,
                None,
            )
        }
        "grpc" => {
            let grpc_opts = obj.get("grpc-opts").and_then(Value::as_object);
            let svc = grpc_opts
                .and_then(|g| opt_str(g, "grpc-service-name"))
                .unwrap_or("GunService")
                .to_string();
            (
                VmessTransport::Grpc {
                    service_name: svc.clone(),
                },
                None,
                None,
                Some(svc),
            )
        }
        other => {
            return Err(format!(
                "暂不支持 VMess network={other}（当前支持 tcp / ws / grpc），已安全跳过"
            ));
        }
    };
    let node = VmessNodeConfig {
        name: name.to_string(),
        server: server.clone(),
        port,
        uuid: uuid.clone(),
        sni: sni.clone(),
        cipher: cipher.clone(),
        transport,
        spki_sha256: None,
    };
    node.validate()?;
    let hop = ChainHopConfig::Vmess(VmessHopConfig {
        name: name.to_string(),
        server,
        port,
        uuid,
        sni,
        cipher,
        ws_path,
        ws_host,
        grpc_service_name,
        spki_sha256: None,
        allow_insecure: false,
    });
    hop.validate().map_err(|e| e.to_string())?;
    Ok((CoreNodeConfig::Vmess(node), hop))
}

fn convert_socks5(name: &str, obj: &Map<String, Value>) -> Result<(CoreNodeConfig, ChainHopConfig), String> {
    if opt_bool(obj, "skip-cert-verify")?.unwrap_or(false) {
        return Err("安全策略拒绝：skip-cert-verify=true 已被禁止".into());
    }
    let server = opt_str(obj, "server")
        .ok_or_else(|| "缺少 server 字段".to_string())?
        .to_string();
    let port = req_port(obj)?;
    let tls = opt_bool(obj, "tls")?.unwrap_or(false);
    let sni = if tls {
        Some(
            opt_str(obj, "sni")
                .or_else(|| opt_str(obj, "servername"))
                .unwrap_or(&server)
                .to_string(),
        )
    } else {
        None
    };
    let username = opt_str(obj, "username").map(str::to_string);
    let password = opt_str(obj, "password").map(str::to_string);

    let node = Socks5NodeConfig {
        name: name.to_string(),
        server,
        port,
        tls,
        sni,
        spki_sha256: None,
        username,
        password,
        remote_dns: true,
    };
    node.validate().map_err(|e| e.to_string())?;
    Ok((
        CoreNodeConfig::Socks5(node.clone()),
        ChainHopConfig::Socks5(node),
    ))
}

fn convert_http(name: &str, obj: &Map<String, Value>) -> Result<(CoreNodeConfig, ChainHopConfig), String> {
    if opt_bool(obj, "skip-cert-verify")?.unwrap_or(false) {
        return Err("安全策略拒绝：skip-cert-verify=true 已被禁止".into());
    }
    let server = opt_str(obj, "server")
        .ok_or_else(|| "缺少 server 字段".to_string())?
        .to_string();
    let port = req_port(obj)?;
    let tls = opt_bool(obj, "tls")?.unwrap_or(false);
    let sni = if tls {
        Some(
            opt_str(obj, "sni")
                .or_else(|| opt_str(obj, "servername"))
                .unwrap_or(&server)
                .to_string(),
        )
    } else {
        None
    };
    let username = opt_str(obj, "username").map(str::to_string);
    let password = opt_str(obj, "password").map(str::to_string);

    let node = HttpProxyNodeConfig {
        name: name.to_string(),
        server,
        port,
        tls,
        sni,
        spki_sha256: None,
        username,
        password,
    };
    node.validate().map_err(|e| e.to_string())?;
    Ok((
        CoreNodeConfig::HttpProxy(node.clone()),
        ChainHopConfig::HttpProxy(node),
    ))
}

struct ParsedEntry {
    kind: String,
    node: CoreNodeConfig,
    hop: ChainHopConfig,
    dialer_proxy: Option<String>,
}

fn resolve_dialer_chain(
    start: &str,
    by_name: &HashMap<String, ParsedEntry>,
) -> Result<Vec<ChainHopConfig>, String> {
    let mut rev_hops: Vec<ChainHopConfig> = Vec::new();
    let mut visiting: HashSet<String> = HashSet::new();
    let mut curr = start;
    loop {
        if !visiting.insert(curr.to_string()) {
            return Err("检测到 dialer-proxy 循环引用".into());
        }
        let entry = by_name
            .get(curr)
            .ok_or_else(|| format!("dialer-proxy 引用的上游节点不可用或被跳过：{curr}"))?;
        rev_hops.push(entry.hop.clone());
        if rev_hops.len() > MAX_CHAIN_HOPS {
            return Err(format!(
                "dialer-proxy 跳数超过上限（最多 {MAX_CHAIN_HOPS} 跳）"
            ));
        }
        match entry.dialer_proxy.as_deref() {
            Some(upstream) => curr = upstream,
            None => break,
        }
    }
    rev_hops.reverse();
    if rev_hops.len() < MIN_CHAIN_HOPS {
        return Err("dialer-proxy 链至少需要 2 跳".into());
    }
    Ok(rev_hops)
}

fn pick_preferred_active_node(
    root: &Map<String, Value>,
    available: &HashSet<String>,
) -> Option<String> {
    let groups = root.get("proxy-groups")?.as_array()?;
    for grp in groups {
        let Some(gobj) = grp.as_object() else {
            continue;
        };
        let Some(members) = gobj.get("proxies").and_then(Value::as_array) else {
            continue;
        };
        for m in members {
            if let Some(name) = m.as_str() {
                if available.contains(name) {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

/// Parse a Mihomo / Clash YAML configuration into native Airlock nodes and
/// synthesized `dialer-proxy` chains, reusing `yaml_import`'s hardened pre-scanner.
pub fn parse_mihomo_yaml_to_core_profile(raw_yaml: &[u8]) -> Result<MihomoImportReport, String> {
    if raw_yaml.is_empty() {
        return Err("YAML 内容为空".into());
    }
    let parsed = parse_yaml_bytes_canonical(
        raw_yaml,
        MAX_IMPORT_INPUT_BYTES,
        DEFAULT_BUILTIN_MAX_ALIASES_EXPANDED,
    )
    .map_err(|e| format!("YAML 解析失败：{e}"))?;

    let root = parsed
        .as_object()
        .ok_or_else(|| "Mihomo/Clash YAML 顶层必须是映射对象".to_string())?;
    let proxies = root
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or_else(|| "Mihomo/Clash YAML 缺少 proxies 列表".to_string())?;
    if proxies.is_empty() {
        return Err("proxies 列表为空".into());
    }

    let mut ordered_names: Vec<String> = Vec::new();
    let mut by_name: HashMap<String, ParsedEntry> = HashMap::new();
    let mut skipped: Vec<MihomoSkippedNode> = Vec::new();

    for (idx, item) in proxies.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            skipped.push(MihomoSkippedNode {
                name: format!("proxies[{idx}]"),
                kind: "invalid".into(),
                reason: "节点定义不是映射对象".into(),
            });
            continue;
        };
        let fallback_name = format!("node-{idx}");
        let name = sanitize_node_name(opt_str(obj, "name"), &fallback_name);
        let kind = opt_str(obj, "type")
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        if by_name.contains_key(&name) {
            skipped.push(MihomoSkippedNode {
                name,
                kind,
                reason: "节点名称重复，已跳过".into(),
            });
            continue;
        }
        let dialer_proxy = opt_str(obj, "dialer-proxy").map(str::to_string);

        let converted = match kind.as_str() {
            "vless" => convert_vless(&name, obj),
            "hysteria2" => convert_hysteria2(&name, obj),
            "tuic" => convert_tuic(&name, obj),
            "trojan" => convert_trojan(&name, obj),
            "vmess" => convert_vmess(&name, obj),
            "ss" => convert_shadowsocks(&name, obj),
            "socks5" => convert_socks5(&name, obj),
            "http" => convert_http(&name, obj),
            other => Err(format!(
                "暂不支持该 Mihomo 协议类型（{other}），已安全跳过"
            )),
        };

        match converted {
            Ok((node, hop)) => {
                ordered_names.push(name.clone());
                by_name.insert(
                    name.clone(),
                    ParsedEntry {
                        kind,
                        node,
                        hop,
                        dialer_proxy,
                    },
                );
            }
            Err(reason) => {
                skipped.push(MihomoSkippedNode { name, kind, reason });
            }
        }
    }

    let mut final_nodes: Vec<CoreNodeConfig> = Vec::new();
    let mut used_chain_ids: HashSet<String> = HashSet::new();
    let mut chain_count = 0usize;

    for (idx, name) in ordered_names.iter().enumerate() {
        if final_nodes.len() >= 64 {
            skipped.push(MihomoSkippedNode {
                name: name.clone(),
                kind: by_name
                    .get(name)
                    .map(|e| e.kind.clone())
                    .unwrap_or_else(|| "unknown".into()),
                reason: "超过内置单配置 64 节点上限，已跳过".into(),
            });
            continue;
        }
        let Some(entry) = by_name.get(name) else {
            continue;
        };
        if entry.dialer_proxy.is_some() {
            match resolve_dialer_chain(name, &by_name) {
                Ok(hops) => {
                    let mut id = sanitize_chain_id(name, idx);
                    let mut suffix = 2usize;
                    while !used_chain_ids.insert(id.clone()) {
                        id = format!("{}-{suffix}", sanitize_chain_id(name, idx));
                        suffix += 1;
                    }
                    let require_encrypted_entry = hops[0].is_encrypted();
                    let route = ChainRouteConfig {
                        id,
                        name: name.clone(),
                        hops,
                        require_encrypted_entry,
                        expected_exit_country: None,
                    };
                    let chain_node = CoreNodeConfig::Chain(route);
                    match chain_node.validate() {
                        Ok(()) => {
                            final_nodes.push(chain_node);
                            chain_count += 1;
                        }
                        Err(e) => {
                            skipped.push(MihomoSkippedNode {
                                name: name.clone(),
                                kind: "chain".into(),
                                reason: format!("dialer-proxy 链校验失败：{e}"),
                            });
                        }
                    }
                }
                Err(reason) => {
                    skipped.push(MihomoSkippedNode {
                        name: name.clone(),
                        kind: "chain".into(),
                        reason,
                    });
                }
            }
        } else {
            final_nodes.push(entry.node.clone());
        }
    }

    if final_nodes.is_empty() {
        let preview = skipped
            .iter()
            .take(3)
            .map(|s| format!("{}({})", s.name, s.kind))
            .collect::<Vec<_>>()
            .join("、");
        return Err(format!(
            "YAML 中没有可导入的安全节点（已跳过 {} 项：{preview}）",
            skipped.len()
        ));
    }

    let available: HashSet<String> = final_nodes.iter().map(|n| n.name().to_string()).collect();
    let active_node = pick_preferred_active_node(root, &available)
        .or_else(|| final_nodes.first().map(|n| n.name().to_string()));

    let profile = CoreProfile {
        version: 1,
        nodes: final_nodes,
        active_node,
        failover_enabled: true,
    };
    profile.validate()?;

    let imported_count = profile.nodes.len();
    let skipped_count = skipped.len();
    Ok(MihomoImportReport {
        profile,
        imported_count,
        chain_count,
        skipped_count,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_UUID: &str = "11111111-2222-3333-4444-555555555555";
    const CANARY_PW: &str = "CANARY_SECRET_PASS_998877";

    #[test]
    fn parses_vless_trojan_socks5_http_and_dialer_proxy_chains_with_honest_skips() {
        let yaml = format!(
            r#"
proxies:
  - name: vless-relay
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: {SAMPLE_UUID}
    tls: true
    servername: cdn.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: edge.example.com
  - name: trojan-hk
    type: trojan
    server: 198.51.100.20
    port: 443
    password: {CANARY_PW}
    sni: trojan.example.com
  - name: res-socks
    type: socks5
    server: 203.0.113.10
    port: 1080
    username: shopuser
    password: {CANARY_PW}
    dialer-proxy: vless-relay
  - name: res-http-3hop
    type: http
    server: 203.0.113.20
    port: 8080
    dialer-proxy: res-socks
  - name: bad-insecure
    type: vless
    server: 198.51.100.30
    port: 443
    uuid: {SAMPLE_UUID}
    tls: true
    skip-cert-verify: true
  - name: good-reality
    type: vless
    server: 198.51.100.31
    port: 443
    uuid: {SAMPLE_UUID}
    tls: true
    servername: www.microsoft.com
    flow: xtls-rprx-vision
    client-fingerprint: chrome
    reality-opts:
      public-key: ERERERERERERERERERERERERERERERERERERERERERE
      short-id: 01ab
  - name: good-grpc
    type: vless
    server: 198.51.100.34
    port: 443
    uuid: {SAMPLE_UUID}
    tls: true
    servername: grpc.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: MyGun
  - name: good-ss
    type: ss
    server: 198.51.100.32
    port: 8388
    cipher: aes-256-gcm
    password: {CANARY_PW}
  - name: bad-ss-rc4
    type: ss
    server: 198.51.100.40
    port: 8388
    cipher: rc4-md5
    password: {CANARY_PW}
  - name: good-vmess-aead
    type: vmess
    server: 198.51.100.41
    port: 443
    uuid: {SAMPLE_UUID}
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    network: ws
    ws-opts:
      path: /vm
  - name: bad-vmess-legacy
    type: vmess
    server: 198.51.100.42
    port: 443
    uuid: {SAMPLE_UUID}
    alterId: 64
    tls: true
  - name: good-tuic
    type: tuic
    server: 198.51.100.43
    port: 8443
    uuid: {SAMPLE_UUID}
    password: {CANARY_PW}
    sni: tuic.example.com
  - name: good-vless-h2
    type: vless
    server: 198.51.100.44
    port: 443
    uuid: {SAMPLE_UUID}
    tls: true
    servername: h2.example.com
    network: h2
    h2-opts:
      path: /h2
      host:
        - h2.example.com
  - name: hy2-node
    type: hysteria2
    server: 198.51.100.33
    port: 443
    password: {CANARY_PW}
    obfs: salamander
    obfs-password: {CANARY_PW}
    up: "50 Mbps"
    down: "200 Mbps"
proxy-groups:
  - name: Auto
    type: select
    proxies:
      - res-socks
"#
        );

        assert!(looks_like_mihomo_yaml(&yaml));
        assert!(!looks_like_mihomo_yaml("{\"nodes\":[]}"));
        assert!(!looks_like_mihomo_yaml("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls#n"));

        let report = parse_mihomo_yaml_to_core_profile(yaml.as_bytes()).unwrap();
        assert_eq!(report.imported_count, 11);
        assert_eq!(report.chain_count, 2);
        assert_eq!(report.skipped_count, 3);
        assert_eq!(report.profile.active_node.as_deref(), Some("res-socks"));

        // Verify 2-hop and 3-hop chain ordering (entry relay FIRST, residential exit LAST).
        let c2 = report
            .profile
            .nodes
            .iter()
            .find(|n| n.name() == "res-socks")
            .unwrap();
        match c2 {
            CoreNodeConfig::Chain(route) => {
                assert_eq!(route.hops.len(), 2);
                assert_eq!(route.hops[0].kind(), "vless");
                assert_eq!(route.hops[1].kind(), "socks5");
                assert!(route.require_encrypted_entry);
            }
            other => panic!("expected 2-hop chain, got {other:?}"),
        }

        let c3 = report
            .profile
            .nodes
            .iter()
            .find(|n| n.name() == "res-http-3hop")
            .unwrap();
        match c3 {
            CoreNodeConfig::Chain(route) => {
                assert_eq!(route.hops.len(), 3);
                assert_eq!(route.hops[0].kind(), "vless");
                assert_eq!(route.hops[1].kind(), "socks5");
                assert_eq!(route.hops[2].kind(), "http_proxy");
            }
            other => panic!("expected 3-hop chain, got {other:?}"),
        }

        // Zero secrets in summary JSON / skipped reasons.
        let summary_json = serde_json::to_string(&report.summary()).unwrap();
        assert!(!summary_json.contains(SAMPLE_UUID));
        assert!(!summary_json.contains(CANARY_PW));
        assert!(!summary_json.contains("shopuser"));

        // Roundtrip through CoreProfile::parse_import_text!
        let via_text = CoreProfile::parse_import_text(&yaml).unwrap();
        assert_eq!(via_text.digest_v2(), report.profile.digest_v2());
    }

    #[test]
    fn rejects_dialer_proxy_cycle_and_alias_bomb() {
        let cycle = r#"
proxies:
  - name: a
    type: socks5
    server: 198.51.100.1
    port: 1080
    dialer-proxy: b
  - name: b
    type: socks5
    server: 198.51.100.2
    port: 1080
    dialer-proxy: a
"#;
        let err = parse_mihomo_yaml_to_core_profile(cycle.as_bytes()).unwrap_err();
        assert!(err.contains("没有可导入的安全节点"));

        let bomb = "proxies:\n  - &a {name: x}\n  - *a\n  - *a\n";
        let err_bomb = parse_mihomo_yaml_to_core_profile(bomb.as_bytes()).unwrap_err();
        assert!(err_bomb.contains("YAML 解析失败"));
    }

    #[test]
    fn fails_closed_when_all_nodes_are_insecure_or_unsupported() {
        let yaml = format!(
            r#"
proxies:
  - name: insecure-trojan
    type: trojan
    server: 198.51.100.5
    port: 443
    password: {CANARY_PW}
    skip-cert-verify: true
"#
        );
        let err = parse_mihomo_yaml_to_core_profile(yaml.as_bytes()).unwrap_err();
        assert!(!err.contains(CANARY_PW));
        assert!(err.contains("insecure-trojan"));
    }
}

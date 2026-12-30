//! CLI entry point for `cm-server`:
//! - `init`: generate ECDSA P-256 server cert (+ Ed25519 mTLS client cert), SPKI pin, server config, client profile & systemd unit
//! - `serve`: start TLS 1.3 + HTTP/2 tunnel server with decoy fallback & post-DNS SSRF filter
//! - `add-client`: enroll a new mTLS or PSK device atomically into `server-config.json`
//! - `list-clients`: list registered device credentials (zero secrets)
//! - `revoke-client`: revoke a device by SPKI SHA-256 or PSK `key_id`
//! - `doctor`: verify config, TLS cert/key match, file permissions, and decoy readiness

use cm_proto::auth::{decode_hex, encode_hex_lower, random_hex};
use cm_proto::cert::{
    extract_spki_der, generate_ecdsa_p256_cert, generate_ed25519_cert, parse_certs_pem,
    parse_private_key_pem, OptionalPinnedClientVerifier,
};
use cm_proto::uri::{CmAuthConfig, CmNodeConfig, CmProfile, CmTransport};
use cm_server::{start_server, PskKeyEntry, ServerConfig, DEFAULT_DECOY_HTML, SERVER_VERSION};
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn usage() -> &'static str {
    "Usage:\n  \
     cm-server init --domain <host> --out-dir <dir> [--listen 0.0.0.0:443] [--server-addr <ip_or_host>]\n                 \
     [--port 443] [--node-id <name>] [--auth mtls|psk] [--egress-ip <ip>] [--egress-country <CC>]\n                 \
     [--decoy-dir <dir>] [--force]\n  \
     cm-server serve --config <server-config.json>\n  \
     cm-server add-client --config <server-config.json> --domain <sni> --out-dir <dir>\n                       \
     [--server-addr <ip_or_host>] [--port 443] [--name <device>] [--auth mtls|psk] [--force]\n  \
     cm-server list-clients --config <server-config.json>\n  \
     cm-server revoke-client --config <server-config.json> --id <spki_sha256_or_key_id> [--force]\n  \
     cm-server doctor --config <server-config.json>\n  \
     cm-server --version | --help\n"
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {e}", dir.display()))
}

fn write_private_file_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target filename: {}", path.display()))?;
    let suffix = random_hex(8).map_err(|e| e.to_string())?;
    let tmp_name = format!(".{file_name}.tmp.{}.{suffix}", std::process::id());
    let tmp = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("create temp {}: {e}", tmp.display()))?;

    let write_res = (|| -> Result<(), String> {
        f.write_all(data)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {}: {e}", path.display()));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

/// Exclusive sibling `<config>.lock` guard created with `O_CREAT | O_EXCL` and released on `Drop`.
struct ConfigLockGuard(PathBuf);

impl ConfigLockGuard {
    fn acquire(cfg_path: &Path) -> Result<Self, String> {
        let mut lock_os = cfg_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);

        for attempt in 0..100u32 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Self(lock_path));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if attempt + 1 == 100 {
                        return Err(format!(
                            "timed out acquiring config lock {} (remove stale lock if no other cm-server command is running)",
                            lock_path.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    return Err(format!(
                        "failed to acquire config lock {}: {e}",
                        lock_path.display()
                    ));
                }
            }
        }
        Err(format!("failed to acquire config lock {}", lock_path.display()))
    }
}

impl Drop for ConfigLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn validate_domain_arg(domain: &str) -> Result<String, String> {
    let trimmed = domain.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed.is_ascii()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("--domain must be a valid non-empty ASCII hostname or IP".into());
    }
    ServerName::try_from(trimmed)
        .map_err(|_| format!("invalid --domain (must be valid DNS name or IP): {trimmed:?}"))?;
    Ok(trimmed.to_string())
}

fn load_server_config(path: &Path) -> Result<ServerConfig, String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn server_spki_sha256(cfg: &ServerConfig) -> Result<String, String> {
    let certs = parse_certs_pem(cfg.tls_cert_pem.as_bytes()).map_err(|e| e.to_string())?;
    let leaf = certs.first().ok_or("server tls_cert_pem contains no certs")?;
    let spki = extract_spki_der(leaf.as_ref()).map_err(|e| e.to_string())?;
    Ok(encode_hex_lower(&Sha256::digest(spki)))
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let mut domain = None::<String>;
    let mut out_dir = None::<PathBuf>;
    let mut listen = "0.0.0.0:443".to_string();
    let mut server_addr = None::<String>;
    let mut port = 443u16;
    let mut node_id = None::<String>;
    let mut auth_mode = "mtls".to_string();
    let mut egress_ip = None::<String>;
    let mut egress_country = None::<String>;
    let mut decoy_dir = None::<String>;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match args[i].as_str() {
            "--domain" => domain = Some(next(&mut i, "--domain")?),
            "--out-dir" => out_dir = Some(PathBuf::from(next(&mut i, "--out-dir")?)),
            "--listen" => listen = next(&mut i, "--listen")?,
            "--server-addr" => server_addr = Some(next(&mut i, "--server-addr")?),
            "--port" => {
                port = next(&mut i, "--port")?
                    .parse::<u16>()
                    .map_err(|_| "invalid --port".to_string())?;
            }
            "--node-id" => node_id = Some(next(&mut i, "--node-id")?),
            "--auth" => auth_mode = next(&mut i, "--auth")?,
            "--egress-ip" => egress_ip = Some(next(&mut i, "--egress-ip")?),
            "--egress-country" => egress_country = Some(next(&mut i, "--egress-country")?),
            "--decoy-dir" => decoy_dir = Some(next(&mut i, "--decoy-dir")?),
            "--force" => force = true,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let domain = validate_domain_arg(&domain.ok_or("--domain is required")?)?;
    let out_dir = out_dir.ok_or("--out-dir is required")?;
    if port == 0 {
        return Err("--port must be 1..=65535".into());
    }
    listen
        .parse::<SocketAddr>()
        .map_err(|_| format!("invalid --listen socket address: {listen:?}"))?;
    if let Some(ref d) = decoy_dir {
        if d.trim().is_empty() {
            return Err("--decoy-dir must not be empty".into());
        }
    }

    let cfg_path = out_dir.join("server-config.json");
    if !force && fs::symlink_metadata(&cfg_path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing {} (pass --force to overwrite)",
            cfg_path.display()
        ));
    }

    let connect_host = server_addr.unwrap_or_else(|| domain.clone());
    let node_name = node_id.unwrap_or_else(|| format!("cm-{domain}"));

    let mut dns_sans: Vec<&str> = Vec::new();
    let mut ip_sans: Vec<IpAddr> = Vec::new();
    if let Ok(ip) = domain.parse::<IpAddr>() {
        ip_sans.push(ip);
    } else {
        dns_sans.push(domain.as_str());
    }
    if let Ok(ip) = connect_host.parse::<IpAddr>() {
        if !ip_sans.contains(&ip) {
            ip_sans.push(ip);
        }
    }

    // Use ECDSA P-256 for the server certificate so browsers, OpenSSL, and macOS
    // LibreSSL curl complete TLS 1.3 cleanly and receive the static decoy site.
    let server_cert = generate_ecdsa_p256_cert(&domain, &dns_sans, &ip_sans, true)
        .map_err(|e| e.to_string())?;
    // 192-bit CSPRNG secret prefix ("cm_" + 48 hex chars = 51 chars <= 64).
    let secret_prefix = format!("cm_{}", random_hex(24).map_err(|e| e.to_string())?);

    let mut allowed_client_spki_sha256 = Vec::new();
    let mut psk_keys = Vec::new();
    let client_auth = match auth_mode.as_str() {
        "mtls" => {
            let client_cert = generate_ed25519_cert("claude-monitor-client", &[], &[], false)
                .map_err(|e| e.to_string())?;
            allowed_client_spki_sha256.push(client_cert.spki_sha256_hex.clone());
            CmAuthConfig::Mtls {
                client_cert_pem: client_cert.cert_pem,
                client_key_pem: String::from_utf8(client_cert.key_pem.expose().to_vec())
                    .map_err(|_| "non-utf8 client key".to_string())?,
            }
        }
        "psk" => {
            let key_id = format!("k{}", random_hex(4).map_err(|e| e.to_string())?);
            let psk_hex = random_hex(32).map_err(|e| e.to_string())?;
            psk_keys.push(PskKeyEntry {
                key_id: key_id.clone(),
                psk_hex: psk_hex.clone(),
            });
            CmAuthConfig::Psk { key_id, psk_hex }
        }
        other => return Err(format!("invalid --auth {other:?} (expected mtls|psk)")),
    };

    let server_cfg = ServerConfig {
        listen,
        node_id: node_name.clone(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec())
            .map_err(|_| "non-utf8 server key".to_string())?,
        secret_prefix: secret_prefix.clone(),
        allowed_client_spki_sha256,
        psk_keys,
        decoy_html: DEFAULT_DECOY_HTML.to_string(),
        decoy_dir,
        egress_ip,
        egress_country,
        egress_asn: None,
        max_streams_per_conn: 256,
        dial_timeout_ms: 10_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: None,
    };

    let client_node = CmNodeConfig {
        name: node_name.clone(),
        server: connect_host,
        port,
        sni: domain.clone(),
        spki_sha256: server_cert.spki_sha256_hex.clone(),
        secret_prefix,
        require_webpki: false,
        transport: CmTransport::H2,
        auth: client_auth,
    };
    let client_profile = CmProfile {
        version: 1,
        nodes: vec![client_node.clone()],
        active_node: Some(node_name),
        failover_enabled: true,
    };
    let digest_v2 = client_profile.digest_v2();

    ensure_private_dir(&out_dir)?;

    let srv_json = serde_json::to_vec_pretty(&server_cfg).map_err(|e| e.to_string())?;
    let cli_json = serde_json::to_vec_pretty(&client_profile).map_err(|e| e.to_string())?;
    write_private_file_atomic(&cfg_path, &srv_json, 0o600)?;
    write_private_file_atomic(&out_dir.join("client-profile.json"), &cli_json, 0o600)?;

    if let Ok(uri) = client_node.to_psk_uri() {
        write_private_file_atomic(
            &out_dir.join("client-uri.txt"),
            format!("{uri}\n").as_bytes(),
            0o600,
        )?;
    }

    let cred_cfg_path = fs::canonicalize(&cfg_path).unwrap_or_else(|_| cfg_path.clone());
    let cred_cfg_str = cred_cfg_path.display().to_string();
    if cred_cfg_str.contains('\n') || cred_cfg_str.contains('\r') {
        return Err("config path must not contain newline characters".into());
    }
    let systemd_unit = format!(
        "[Unit]\n\
Description=Claude Monitor Tunnel Server (cm-server)\n\
After=network-online.target\n\
Wants=network-online.target\n\n\
[Service]\n\
Type=simple\n\
DynamicUser=yes\n\
LoadCredential=server-config.json:{cred_cfg_str}\n\
ExecStart=/usr/local/bin/cm-server serve --config ${{CREDENTIALS_DIRECTORY}}/server-config.json\n\
Restart=on-failure\n\
RestartSec=2s\n\
NoNewPrivileges=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
PrivateTmp=yes\n\
PrivateDevices=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectControlGroups=yes\n\
RestrictAddressFamilies=AF_INET AF_INET6\n\
LockPersonality=yes\n\
AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n\
MemoryMax=256M\n\
LimitNOFILE=65536\n\n\
[Install]\n\
WantedBy=multi-user.target\n"
    );
    write_private_file_atomic(
        &out_dir.join("cm-server.service"),
        systemd_unit.as_bytes(),
        0o644,
    )?;

    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "domain": domain,
            "auth": auth_mode,
            "spki_sha256": server_cert.spki_sha256_hex,
            "profile_digest_v2": digest_v2,
            "out_dir": out_dir.display().to_string(),
        })
    );
    Ok(())
}

fn cmd_add_client(args: &[String]) -> Result<(), String> {
    let mut cfg_path = None::<PathBuf>;
    let mut domain = None::<String>;
    let mut server_addr = None::<String>;
    let mut port = 443u16;
    let mut name = "claude-client".to_string();
    let mut auth_mode = "mtls".to_string();
    let mut out_dir = None::<PathBuf>;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match args[i].as_str() {
            "--config" => cfg_path = Some(PathBuf::from(next(&mut i, "--config")?)),
            "--domain" => domain = Some(next(&mut i, "--domain")?),
            "--server-addr" => server_addr = Some(next(&mut i, "--server-addr")?),
            "--port" => {
                port = next(&mut i, "--port")?
                    .parse::<u16>()
                    .map_err(|_| "invalid --port".to_string())?;
            }
            "--name" => name = next(&mut i, "--name")?,
            "--auth" => auth_mode = next(&mut i, "--auth")?,
            "--out-dir" => out_dir = Some(PathBuf::from(next(&mut i, "--out-dir")?)),
            "--force" => force = true,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let cfg_path = cfg_path.ok_or("--config is required")?;
    let domain = validate_domain_arg(&domain.ok_or("--domain is required")?)?;
    let out_dir = out_dir.ok_or("--out-dir is required")?;
    if port == 0 {
        return Err("--port must be 1..=65535".into());
    }

    let trimmed_name = name.trim();
    if trimmed_name.is_empty()
        || trimmed_name.len() > 64
        || trimmed_name.chars().any(|c| c.is_control())
        || !trimmed_name.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return Err(
            "--name must be 1..=64 printable chars containing at least one ASCII alphanumeric character"
                .into(),
        );
    }
    let safe_name: String = trimmed_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let prof_path = out_dir.join(format!("{safe_name}-profile.json"));
    let uri_path = out_dir.join(format!("{safe_name}-uri.txt"));
    if !force && fs::symlink_metadata(&prof_path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing {} (pass --force to overwrite)",
            prof_path.display()
        ));
    }
    if !force && auth_mode == "psk" && fs::symlink_metadata(&uri_path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing {} (pass --force to overwrite)",
            uri_path.display()
        ));
    }

    let _lock = ConfigLockGuard::acquire(&cfg_path)?;
    let mut cfg = load_server_config(&cfg_path)?;
    let srv_spki = server_spki_sha256(&cfg)?;

    let (client_id, client_auth) = match auth_mode.as_str() {
        "mtls" => {
            let cert =
                generate_ed25519_cert(trimmed_name, &[], &[], false).map_err(|e| e.to_string())?;
            let id = cert.spki_sha256_hex.clone();
            cfg.allowed_client_spki_sha256.push(id.clone());
            (
                id,
                CmAuthConfig::Mtls {
                    client_cert_pem: cert.cert_pem,
                    client_key_pem: String::from_utf8(cert.key_pem.expose().to_vec())
                        .map_err(|_| "non-utf8 key".to_string())?,
                },
            )
        }
        "psk" => {
            let key_id = format!("k{}", random_hex(4).map_err(|e| e.to_string())?);
            let psk_hex = random_hex(32).map_err(|e| e.to_string())?;
            cfg.psk_keys.push(PskKeyEntry {
                key_id: key_id.clone(),
                psk_hex: psk_hex.clone(),
            });
            (key_id.clone(), CmAuthConfig::Psk { key_id, psk_hex })
        }
        other => return Err(format!("invalid --auth {other:?} (expected mtls|psk)")),
    };

    let srv_json = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
    write_private_file_atomic(&cfg_path, &srv_json, 0o600)?;

    let node = CmNodeConfig {
        name: cfg.node_id.clone(),
        server: server_addr.unwrap_or_else(|| domain.clone()),
        port,
        sni: domain,
        spki_sha256: srv_spki,
        secret_prefix: cfg.secret_prefix.clone(),
        require_webpki: false,
        transport: CmTransport::H2,
        auth: client_auth,
    };
    let profile = CmProfile {
        version: 1,
        nodes: vec![node.clone()],
        active_node: Some(cfg.node_id.clone()),
        failover_enabled: true,
    };

    ensure_private_dir(&out_dir)?;
    write_private_file_atomic(
        &prof_path,
        &serde_json::to_vec_pretty(&profile).map_err(|e| e.to_string())?,
        0o600,
    )?;
    if let Ok(uri) = node.to_psk_uri() {
        write_private_file_atomic(&uri_path, format!("{uri}\n").as_bytes(), 0o600)?;
    }

    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "auth": auth_mode,
            "client_id": client_id,
            "profile_path": prof_path.display().to_string(),
            "profile_digest_v2": profile.digest_v2(),
            "restart_required": true,
        })
    );
    Ok(())
}

fn cmd_list_clients(args: &[String]) -> Result<(), String> {
    let cfg_path = parse_single_config_flag(args)?;
    let cfg = load_server_config(&cfg_path)?;
    let psk_ids: Vec<&str> = cfg.psk_keys.iter().map(|k| k.key_id.as_str()).collect();
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "node_id": cfg.node_id,
            "mtls_count": cfg.allowed_client_spki_sha256.len(),
            "mtls_spkis": cfg.allowed_client_spki_sha256,
            "psk_count": psk_ids.len(),
            "psk_key_ids": psk_ids,
        })
    );
    Ok(())
}

fn cmd_revoke_client(args: &[String]) -> Result<(), String> {
    let mut cfg_path = None::<PathBuf>;
    let mut target_id = None::<String>;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                cfg_path = args.get(i).map(PathBuf::from);
            }
            "--id" => {
                i += 1;
                target_id = args.get(i).cloned();
            }
            "--force" => force = true,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let cfg_path = cfg_path.ok_or("--config is required")?;
    let target_id = target_id.ok_or("--id is required")?;

    let _lock = ConfigLockGuard::acquire(&cfg_path)?;
    let mut cfg = load_server_config(&cfg_path)?;
    let before_mtls = cfg.allowed_client_spki_sha256.len();
    let before_psk = cfg.psk_keys.len();
    cfg.allowed_client_spki_sha256
        .retain(|s| !s.eq_ignore_ascii_case(&target_id));
    cfg.psk_keys.retain(|k| k.key_id != target_id);
    let removed = (before_mtls - cfg.allowed_client_spki_sha256.len())
        + (before_psk - cfg.psk_keys.len());
    if removed == 0 {
        return Err(format!("client id not found: {target_id}"));
    }
    let remaining_mtls = cfg.allowed_client_spki_sha256.len();
    let remaining_psk = cfg.psk_keys.len();
    if remaining_mtls + remaining_psk == 0 && !force {
        return Err(
            "refusing to revoke the last remaining client credential (pass --force to override)"
                .into(),
        );
    }
    let srv_json = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
    write_private_file_atomic(&cfg_path, &srv_json, 0o600)?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "removed": removed,
            "remaining_mtls": remaining_mtls,
            "remaining_psk": remaining_psk,
            "restart_required": true,
        })
    );
    Ok(())
}

fn cmd_doctor(args: &[String]) -> Result<(), String> {
    let cfg_path = parse_single_config_flag(args)?;
    let meta = fs::metadata(&cfg_path).map_err(|e| format!("stat {}: {e}", cfg_path.display()))?;
    let perms_ok = (meta.mode() & 0o077) == 0;
    let cfg = load_server_config(&cfg_path)?;

    let listen_ok = cfg.listen.parse::<SocketAddr>().is_ok();
    let secret_prefix_ok = cfg.secret_prefix.len() >= 8
        && cfg.secret_prefix.len() <= 64
        && cfg
            .secret_prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');

    let certs_res = parse_certs_pem(cfg.tls_cert_pem.as_bytes());
    let key_res = parse_private_key_pem(cfg.tls_key_pem.as_bytes());
    let spki = certs_res
        .as_ref()
        .ok()
        .and_then(|certs| certs.first())
        .and_then(|leaf| extract_spki_der(leaf.as_ref()).ok())
        .map(|der| encode_hex_lower(&Sha256::digest(der)));

    let cert_key_match_ok = match (certs_res, key_res) {
        (Ok(certs), Ok(key)) => {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .ok()
                .and_then(|b| b.with_no_client_auth().with_single_cert(certs, key).ok())
                .is_some()
        }
        _ => false,
    };

    let mtls_pins_ok = OptionalPinnedClientVerifier::new(&cfg.allowed_client_spki_sha256).is_ok();
    let psk_keys_ok = cfg.psk_keys.iter().all(|entry| {
        !entry.key_id.is_empty()
            && entry.key_id.len() <= 32
            && entry
                .key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && decode_hex(&entry.psk_hex).is_ok_and(|raw| raw.len() >= 32)
    });

    let decoy_dir_ok = match cfg.decoy_dir.as_deref() {
        None => true,
        Some(raw) => {
            let trimmed = raw.trim();
            !trimmed.is_empty()
                && fs::canonicalize(trimmed)
                    .ok()
                    .is_some_and(|p| p.is_dir() && fs::read_dir(&p).is_ok())
        }
    };
    let has_auth = !cfg.allowed_client_spki_sha256.is_empty() || !cfg.psk_keys.is_empty();
    let anti_ssrf_production = !cfg.allow_loopback_egress_for_tests;
    let all_ok = perms_ok
        && listen_ok
        && secret_prefix_ok
        && cert_key_match_ok
        && mtls_pins_ok
        && psk_keys_ok
        && decoy_dir_ok
        && has_auth
        && anti_ssrf_production;

    println!(
        "{}",
        serde_json::json!({
            "ok": all_ok,
            "version": SERVER_VERSION,
            "node_id": cfg.node_id,
            "listen": cfg.listen,
            "listen_ok": listen_ok,
            "secret_prefix_ok": secret_prefix_ok,
            "server_spki_sha256": spki,
            "cert_key_match_ok": cert_key_match_ok,
            "config_perms_0600": perms_ok,
            "has_client_auth": has_auth,
            "mtls_pins_ok": mtls_pins_ok,
            "psk_keys_ok": psk_keys_ok,
            "mtls_clients": cfg.allowed_client_spki_sha256.len(),
            "psk_clients": cfg.psk_keys.len(),
            "decoy_dir_ok": decoy_dir_ok,
            "anti_ssrf_production": anti_ssrf_production,
        })
    );
    if !all_ok {
        return Err("doctor found configuration warnings (see JSON output)".into());
    }
    Ok(())
}

fn parse_single_config_flag(args: &[String]) -> Result<PathBuf, String> {
    let mut cfg_path = None::<PathBuf>;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--config" {
            i += 1;
            cfg_path = args.get(i).map(PathBuf::from);
        } else {
            return Err(format!("unknown flag: {}", args[i]));
        }
        i += 1;
    }
    cfg_path.ok_or_else(|| "--config <server-config.json> is required".to_string())
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn cmd_serve(args: &[String]) -> Result<(), String> {
    let cfg_path = parse_single_config_flag(args)?;
    let mut cfg = load_server_config(&cfg_path)?;
    // Production CLI ALWAYS enforces strict anti-SSRF egress.
    cfg.allow_loopback_egress_for_tests = false;

    let handle = start_server(cfg).await.map_err(|e| e.to_string())?;
    eprintln!(
        "cm-server {} listening on {} (TLS 1.3 + HTTP/2)",
        SERVER_VERSION,
        handle.local_addr()
    );
    wait_shutdown_signal().await;
    handle.shutdown().await;
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("--version" | "-V") => {
            println!("cm-server {SERVER_VERSION}");
            Ok(())
        }
        Some("--help" | "-h") | None => {
            print!("{}", usage());
            Ok(())
        }
        Some("init") => cmd_init(&args[1..]),
        Some("add-client") => cmd_add_client(&args[1..]),
        Some("list-clients") => cmd_list_clients(&args[1..]),
        Some("revoke-client") => cmd_revoke_client(&args[1..]),
        Some("doctor") => cmd_doctor(&args[1..]),
        Some("serve") => cmd_serve(&args[1..]).await,
        Some(other) => Err(format!("unknown subcommand: {other}\n{}", usage())),
    };
    if let Err(err) = res {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

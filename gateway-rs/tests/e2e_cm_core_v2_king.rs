//! Exhaustive live-loopback adversarial E2E test suite for Clash Monitor `cm-core` v2.
//!
//! Covers all 6 core pillars end-to-end over real loopback listeners, real TLS 1.3 +
//! HTTP/2 `cm-server`, real `GatewayService`, and real Unix-socket Console v2 RPCs:
//! 1. Multi-hop chaining (`CmTunnel -> SOCKS5(auth)`, `CmTunnel -> HTTP CONNECT(auth)`,
//!    3-hop `CmTunnel -> SOCKS5(auth) -> HTTP CONNECT(auth)`), wrong-auth fail-closed
//!    with zero credential leaks, and instant revocation (`on_gate_revoked` + `0x05 RevokeSession`)
//!    with 0 trailing bytes.
//! 2. Multi-slot zero cross-contamination (`slot-a` vs `slot-b`), per-slot constant-time
//!    auth rejection of cross-slot credentials (`407` / SOCKS5 auth drop), live independent
//!    revocation of `slot-b` while `slot-a` stays 100% live, and `HighRiskClean` refusal of
//!    `Quarantined` / `GeoDrifted` IPs on both `slots.create` and `slots.start`.
//! 3. Fail-closed egress pinning matrix (`E_IP_NOT_PINNED`, IPv4/IPv6 CIDR + `::ffff:`
//!    normalization & `E_CIDR_MISMATCH`, `E_ASN_MISMATCH`, `E_DNS_GEO_MISMATCH`,
//!    `E_GOOGLE_GEO_DRIFT` for `.hk`/CN, and `E_EGRESS_DATA_MISSING`).
//! 4. Anti-Location-Poisoning Shield (zero-MITM pre-dial blocking of Google GLS, Apple
//!    CoreLocation, WebRTC STUN/TURN with 0 upstream bytes + `location_telemetry_blocked_total`),
//!    all 5 Policy Packs (`policy_packs.list` & `policy_packs.apply`), and TLS `ClientHello`
//!    SNI domain-fronting drop with 0 upstream bytes.
//! 5. IP Hygiene & Official Geo-Correction Dossier lifecycle (honest `unavailable` without
//!    `cfc-checks`, drift detection, quarantine, `HighRiskClean` refusal, official correction
//!    dossier URLs + honest disclaimer, submission tracking, cooldown-guarded release strictly
//!    to `RecoveryPending`, and 2-consecutive-clean-check graduation to `Healthy`).
//! 6. Zero-secret leak audit across ALL Console v2 responses + `0o600` atomic persistence
//!    verification on `managed/{slots,ip-hygiene,cm-profile,egress-pin}.json`.

use base64::Engine as _;
use cfc_gateway::clock::{Clock, SystemMonotonicClock};
use cfc_gateway::outbound::{ChainedOutboundDriver, OutboundDriver};
use cfc_gateway::service::{GatewayService, HelperHeartbeat, ServiceConfig};
use cfc_gateway::slots::{SlotConfig, SlotCredential, SlotManager};
use cfc_gateway::types::{Event, APP_SCOPE};
use cm_proto::cert::generate_ed25519_cert;
use cm_proto::chain::{ChainHopConfig, ChainRouteConfig};
use cm_proto::ssrf::validate_target_with_opts;
use cm_proto::uri::{
    CmAuthConfig, CmNodeConfig, CmProfile, CmTransport, HttpProxyNodeConfig, Socks5NodeConfig,
};
use cm_server::{start_server, CmServerHandle, ServerConfig, DEFAULT_DECOY_HTML};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::oneshot;

// ---------------------------------------------------------------------------
// Shared Live-Loopback Test Harnesses
// ---------------------------------------------------------------------------

fn build_synthetic_tls_client_hello(sni: &str) -> Vec<u8> {
    let nb = sni.as_bytes();
    let list_len = 1 + 2 + nb.len();
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0x00); // host_name
    ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    ext.extend_from_slice(nb);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55; 32]);
    body.push(0x00);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = Vec::new();
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

struct TestConsoleClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    next_id: u64,
    session_id: String,
}

impl TestConsoleClient {
    async fn connect(path: &Path) -> Self {
        let stream = UnixStream::connect(path)
            .await
            .expect("connect console-v2.sock");
        let (r, w) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(r),
            writer: w,
            next_id: 1,
            session_id: String::new(),
        };
        let hello = json!({
            "v": 2,
            "id": client.next_id,
            "action": "hello",
            "console_version": "0.7.0",
            "capabilities": ["proxy-v1", "traffic-v1"]
        });
        client.next_id += 1;
        client.write_json(&hello).await;
        loop {
            let ev = client.read_json().await;
            if ev.get("event").and_then(Value::as_str) == Some("attached") {
                client.session_id = ev["session_id"].as_str().unwrap().to_string();
                break;
            }
        }
        client
    }

    async fn write_json(&mut self, v: &Value) {
        let mut line = serde_json::to_vec(v).unwrap();
        line.push(b'\n');
        self.writer.write_all(&line).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn read_json(&mut self) -> Value {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
            .await
            .expect("console read timeout")
            .expect("console read io");
        serde_json::from_str(line.trim()).expect("valid json line")
    }

    async fn rpc(&mut self, action: &str, mut extra: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let obj = extra.as_object_mut().expect("extra object");
        obj.insert("v".into(), json!(2));
        obj.insert("id".into(), json!(id));
        obj.insert("action".into(), json!(action));
        obj.insert("session_id".into(), json!(self.session_id));
        self.write_json(&extra).await;
        loop {
            let ev = self.read_json().await;
            if ev.get("event").and_then(Value::as_str) == Some("reply")
                && ev.get("id").and_then(Value::as_u64) == Some(id)
            {
                return ev;
            }
        }
    }
}

async fn connect_http_connect(
    gw_port: u16,
    target: &str,
    basic_auth: Option<(&str, &str)>,
) -> (TcpStream, String) {
    let mut s = TcpStream::connect(("127.0.0.1", gw_port))
        .await
        .expect("connect proxy");
    let req = if let Some((u, p)) = basic_auth {
        let tok = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {tok}\r\n\r\n"
        )
    } else {
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
    };
    s.write_all(req.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut b))
            .await
            .expect("read connect reply timeout")
            .unwrap();
        if n == 0 {
            break;
        }
        resp.push(b[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    (s, String::from_utf8_lossy(&resp).into_owned())
}

async fn connect_socks5_domain(
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
) -> Result<TcpStream, String> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .map_err(|e| format!("connect socks5: {e}"))?;
    if let Some((u, p)) = auth {
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut mrep = [0u8; 2];
        s.read_exact(&mut mrep)
            .await
            .map_err(|e| format!("socks5 method reply: {e}"))?;
        if mrep != [0x05, 0x02] {
            return Err(format!("unexpected socks5 method: {mrep:?}"));
        }
        let mut areq = vec![0x01, u.len() as u8];
        areq.extend_from_slice(u.as_bytes());
        areq.push(p.len() as u8);
        areq.extend_from_slice(p.as_bytes());
        s.write_all(&areq).await.unwrap();
        let mut arep = [0u8; 2];
        s.read_exact(&mut arep)
            .await
            .map_err(|e| format!("socks5 auth reply: {e}"))?;
        if arep != [0x01, 0x00] {
            return Err(format!("socks5 auth rejected: {arep:?}"));
        }
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut mrep = [0u8; 2];
        s.read_exact(&mut mrep)
            .await
            .map_err(|e| format!("socks5 method reply: {e}"))?;
        if mrep != [0x05, 0x00] {
            return Err(format!("unexpected socks5 no-auth method: {mrep:?}"));
        }
    }

    let hb = target_host.as_bytes();
    let mut creq = vec![0x05, 0x01, 0x00, 0x03, hb.len() as u8];
    creq.extend_from_slice(hb);
    creq.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&creq).await.unwrap();

    let mut crep = [0u8; 10];
    s.read_exact(&mut crep)
        .await
        .map_err(|e| format!("socks5 connect reply: {e}"))?;
    if crep[1] != 0x00 {
        return Err(format!("socks5 connect rep=0x{:02x}", crep[1]));
    }
    Ok(s)
}

async fn spawn_cm_server_node(
    node_name: &str,
    egress_ip: &str,
    egress_cc: &str,
    allow_loopback: bool,
    test_target_override: Option<SocketAddr>,
) -> (CmServerHandle, CmNodeConfig) {
    let sni = format!("{node_name}.cm.local");
    let server_cert =
        generate_ed25519_cert(&sni, &[sni.as_str()], &[IpAddr::V4(Ipv4Addr::LOCALHOST)], true)
            .unwrap();
    let client_cert = generate_ed25519_cert(&format!("cli-{node_name}"), &[], &[], false).unwrap();
    let secret_prefix = format!("cm_king_{node_name}_987654");

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: node_name.into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: secret_prefix.clone(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some(egress_ip.into()),
        egress_country: Some(egress_cc.into()),
        egress_asn: Some("AS64512".into()),
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: allow_loopback,
        test_target_override,
    })
    .await
    .expect("start cm-server");

    let cfg = CmNodeConfig {
        name: node_name.into(),
        server: "127.0.0.1".into(),
        port: srv.local_addr().port(),
        sni,
        spki_sha256: server_cert.spki_sha256_hex,
        secret_prefix,
        require_webpki: false,
        transport: CmTransport::H2,
        auth: CmAuthConfig::Mtls {
            client_cert_pem: client_cert.cert_pem,
            client_key_pem: String::from_utf8(client_cert.key_pem.expose().to_vec()).unwrap(),
        },
    };
    (srv, cfg)
}

#[derive(Debug, Clone)]
struct RecordedSocks5Req {
    atyp: u8,
    target: String,
}

/// Real loopback SOCKS5 RFC 1929 proxy server for multi-hop tests.
/// Routes loopback targets directly (supporting 3-hop chaining to another local hop)
/// and routes external domain targets to `default_upstream`.
async fn spawn_loopback_socks5_proxy(
    expected_auth: (String, String),
    default_upstream: SocketAddr,
) -> (SocketAddr, Arc<StdMutex<Vec<RecordedSocks5Req>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(StdMutex::new(Vec::<RecordedSocks5Req>::new()));
    let rec_srv = Arc::clone(&recorded);

    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let auth = expected_auth.clone();
            let rec = Arc::clone(&rec_srv);
            tokio::spawn(async move {
                // 1. Greeting
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if !methods.contains(&0x02) {
                    let _ = client.write_all(&[0x05, 0xff]).await;
                    return;
                }
                if client.write_all(&[0x05, 0x02]).await.is_err() {
                    return;
                }

                // 2. RFC 1929 username/password
                let mut ah = [0u8; 2];
                if client.read_exact(&mut ah).await.is_err() || ah[0] != 0x01 {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let mut ubuf = vec![0u8; ah[1] as usize];
                if client.read_exact(&mut ubuf).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if client.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut pbuf = vec![0u8; plen[0] as usize];
                if client.read_exact(&mut pbuf).await.is_err() {
                    return;
                }
                if ubuf != auth.0.as_bytes() || pbuf != auth.1.as_bytes() {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                if client.write_all(&[0x01, 0x00]).await.is_err() {
                    return;
                }

                // 3. CONNECT request
                let mut rh = [0u8; 4];
                if client.read_exact(&mut rh).await.is_err() || rh[0] != 0x05 || rh[1] != 0x01 {
                    return;
                }
                let atyp = rh[3];
                let (host, direct_loopback): (String, Option<IpAddr>) = match atyp {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        let v4 = Ipv4Addr::from(ip);
                        let direct = if v4.is_loopback() {
                            Some(IpAddr::V4(v4))
                        } else {
                            None
                        };
                        (v4.to_string(), direct)
                    }
                    0x03 => {
                        let mut dlen = [0u8; 1];
                        if client.read_exact(&mut dlen).await.is_err() {
                            return;
                        }
                        let mut dbuf = vec![0u8; dlen[0] as usize];
                        if client.read_exact(&mut dbuf).await.is_err() {
                            return;
                        }
                        (String::from_utf8_lossy(&dbuf).into_owned(), None)
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        let v6 = std::net::Ipv6Addr::from(ip);
                        let direct = if v6.is_loopback() {
                            Some(IpAddr::V6(v6))
                        } else {
                            None
                        };
                        (v6.to_string(), direct)
                    }
                    _ => return,
                };
                let mut pbytes = [0u8; 2];
                if client.read_exact(&mut pbytes).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(pbytes);
                rec.lock().unwrap().push(RecordedSocks5Req {
                    atyp,
                    target: format!("{host}:{port}"),
                });

                let dial_addr = match direct_loopback {
                    Some(ip) => SocketAddr::new(ip, port),
                    None => default_upstream,
                };
                let Ok(mut upstream) = TcpStream::connect(dial_addr).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (addr, recorded)
}

/// Real loopback HTTP CONNECT proxy server with mandatory Basic Auth.
async fn spawn_loopback_http_connect_proxy(
    expected_auth: (String, String),
    upstream_target: SocketAddr,
) -> (SocketAddr, Arc<StdMutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(StdMutex::new(Vec::<String>::new()));
    let rec_srv = Arc::clone(&recorded);
    let expected_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", expected_auth.0, expected_auth.1))
    );

    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let expected = expected_hdr.clone();
            let rec = Arc::clone(&rec_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let Ok(n) = client.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if buf.len() > 16_384 {
                        return;
                    }
                }
                let head_end = buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| p + 4)
                    .unwrap();
                let head_str = String::from_utf8_lossy(&buf[..head_end]);
                let mut lines = head_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("").to_string();
                if method != "CONNECT" {
                    let _ = client
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                let mut auth_ok = false;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("proxy-authorization")
                            && v.trim() == expected
                        {
                            auth_ok = true;
                        }
                    }
                }
                if !auth_ok {
                    let _ = client
                        .write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    return;
                }
                rec.lock().unwrap().push(target);

                let Ok(mut upstream) = TcpStream::connect(upstream_target).await else {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if head_end < buf.len() && upstream.write_all(&buf[head_end..]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (addr, recorded)
}

/// Read persisted per-slot credentials directly from `<support_dir>/managed/slots.json`
/// in the test's own isolated tempdir (never exposed via Console v2 RPCs!).
fn read_persisted_slot_credentials(support_dir: &Path) -> BTreeMap<String, (String, String)> {
    let raw = std::fs::read_to_string(support_dir.join("managed").join("slots.json"))
        .expect("read managed/slots.json");
    let v: Value = serde_json::from_str(&raw).expect("parse slots.json");
    let mut out = BTreeMap::new();
    for entry in v["slots"].as_array().expect("slots array") {
        let id = entry["config"]["slot_id"].as_str().unwrap().to_string();
        let u = entry["credential"]["username"]
            .as_str()
            .unwrap()
            .to_string();
        let p = entry["credential"]["password"]
            .as_str()
            .unwrap()
            .to_string();
        out.insert(id, (u, p));
    }
    out
}

fn assert_mode_0600(path: &Path) {
    let meta = std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("expected persisted file {}: {e}", path.display()));
    assert!(
        meta.file_type().is_file(),
        "{} must be a regular file (not symlink)",
        path.display()
    );
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o600,
        "{} must have exact permissions 0o600, got 0o{:03o}",
        path.display(),
        mode
    );
}

// ---------------------------------------------------------------------------
// PILLAR 1: Multi-Hop Chaining + Wrong-Auth Fail-Closed + Instant Revocation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pillar1_multihop_chaining_wrong_auth_and_instant_revocation() {
    // Downstream echo target counting hits, storing all received bytes, and signaling EOF.
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_hits_srv = Arc::clone(&echo_hits);
    let last_conn_bytes = Arc::new(StdMutex::new(Vec::<u8>::new()));
    let last_conn_bytes_srv = Arc::clone(&last_conn_bytes);
    let eof_signal: Arc<StdMutex<Option<oneshot::Sender<()>>>> = Arc::new(StdMutex::new(None));
    let eof_signal_srv = Arc::clone(&eof_signal);

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            echo_hits_srv.fetch_add(1, Ordering::SeqCst);
            let bytes_rec = Arc::clone(&last_conn_bytes_srv);
            let eof_tx_slot = Arc::clone(&eof_signal_srv);
            bytes_rec.lock().unwrap().clear();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            if let Some(tx) = eof_tx_slot.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            break;
                        }
                        Ok(n) => {
                            bytes_rec.lock().unwrap().extend_from_slice(&buf[..n]);
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    // Real TLS 1.3 + H2 `cm-server` as hop 0 (loopback allowed strictly for this test's local hops).
    let (cm_srv, hop0_cm) =
        spawn_cm_server_node("relay-jp-01", "198.51.100.10", "JP", true, None).await;

    // Real loopback SOCKS5(auth) and HTTP CONNECT(auth) hops.
    let s5_user = "res_s5_user";
    let s5_pass = "CANARY_S5_AUTH_PASS_777";
    let http_user = "res_http_user";
    let http_pass = "CANARY_HTTP_AUTH_PASS_888";

    let (s5_addr, s5_rec) =
        spawn_loopback_socks5_proxy((s5_user.into(), s5_pass.into()), echo_addr).await;
    let (http_addr, http_rec) =
        spawn_loopback_http_connect_proxy((http_user.into(), http_pass.into()), echo_addr).await;

    let hop1_s5 = Socks5NodeConfig {
        name: "Exit-SOCKS5".into(),
        server: "127.0.0.1".into(),
        port: s5_addr.port(),
        tls: false,
        sni: None,
        spki_sha256: None,
        username: Some(s5_user.into()),
        password: Some(s5_pass.into()),
        remote_dns: true,
    };
    let hop2_http = HttpProxyNodeConfig {
        name: "Exit-HTTP".into(),
        server: "127.0.0.1".into(),
        port: http_addr.port(),
        tls: false,
        sni: None,
        spki_sha256: None,
        username: Some(http_user.into()),
        password: Some(http_pass.into()),
    };

    let target = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();

    // A. 2-hop: CmTunnel -> SOCKS5(auth)
    {
        let route = ChainRouteConfig {
            id: "chain-2hop-s5".into(),
            name: "CM-to-SOCKS5".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm.clone()),
                ChainHopConfig::Socks5(hop1_s5.clone()),
            ],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        let drv = ChainedOutboundDriver::new(route)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true);
        let mut st = drv
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
            .expect("2-hop CmTunnel -> SOCKS5 dial must succeed");
        st.write_all(b"HELLO-2HOP-SOCKS5").await.unwrap();
        let mut reply = [0u8; 17];
        st.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HELLO-2HOP-SOCKS5");
        drop(st);

        let guard = s5_rec.lock().unwrap();
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].atyp, 0x03, "SOCKS5 MUST use ATYP=0x03 remote DNS");
        assert_eq!(guard[0].target, "api.anthropic.com:443");
    }

    // B. 2-hop: CmTunnel -> HTTP CONNECT(auth)
    {
        let route = ChainRouteConfig {
            id: "chain-2hop-http".into(),
            name: "CM-to-HTTP".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm.clone()),
                ChainHopConfig::HttpProxy(hop2_http.clone()),
            ],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        let drv = ChainedOutboundDriver::new(route)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true);
        let mut st = drv
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
            .expect("2-hop CmTunnel -> HTTP CONNECT dial must succeed");
        st.write_all(b"HELLO-2HOP-HTTP").await.unwrap();
        let mut reply = [0u8; 15];
        st.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HELLO-2HOP-HTTP");
        drop(st);

        let guard = http_rec.lock().unwrap();
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0], "api.anthropic.com:443");
    }

    // C. 3-hop: CmTunnel -> SOCKS5(auth) -> HTTP CONNECT(auth)
    let drv_3hop = {
        let route = ChainRouteConfig {
            id: "chain-3hop".into(),
            name: "CM-to-SOCKS5-to-HTTP".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm.clone()),
                ChainHopConfig::Socks5(hop1_s5.clone()),
                ChainHopConfig::HttpProxy(hop2_http.clone()),
            ],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        ChainedOutboundDriver::new(route)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true)
    };
    {
        let mut st = drv_3hop
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
            .expect("3-hop CmTunnel -> SOCKS5 -> HTTP CONNECT dial must succeed");
        st.write_all(b"HELLO-3HOP-CHAIN").await.unwrap();
        let mut reply = [0u8; 16];
        st.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HELLO-3HOP-CHAIN");
        drop(st);

        // Verify BOTH hop 1 (targeting HTTP proxy) AND hop 2 (targeting api.anthropic.com:443) were traversed!
        let s5_log = s5_rec.lock().unwrap();
        assert_eq!(s5_log.len(), 2);
        assert_eq!(s5_log[1].target, format!("127.0.0.1:{}", http_addr.port()));
        let http_log = http_rec.lock().unwrap();
        assert_eq!(http_log.len(), 2);
        assert_eq!(http_log[1], "api.anthropic.com:443");
    }

    // D. Wrong SOCKS5 & HTTP auth fail closed with ZERO credential leak in errors or upstream hits!
    let hits_before_bad_auth = echo_hits.load(Ordering::SeqCst);
    {
        let wrong_s5_secret = "WRONG_S5_SECRET_LEAK_CHECK_999";
        let mut bad_s5 = hop1_s5.clone();
        bad_s5.password = Some(wrong_s5_secret.into());
        let bad_route = ChainRouteConfig {
            id: "bad-s5-auth".into(),
            name: "Bad-S5-Auth".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm.clone()),
                ChainHopConfig::Socks5(bad_s5),
            ],
            require_encrypted_entry: true,
            expected_exit_country: None,
        };
        let bad_drv = ChainedOutboundDriver::new(bad_route)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true);
        let err = match bad_drv
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
        {
            Ok(_) => panic!("wrong SOCKS5 password MUST fail closed"),
            Err(e) => e,
        };
        let err_disp = format!("{err}");
        let err_dbg = format!("{err:?}");
        for leak in [wrong_s5_secret, s5_user] {
            assert!(
                !err_disp.contains(leak) && !err_dbg.contains(leak),
                "SOCKS5 auth error MUST NOT leak credential '{leak}': disp={err_disp}, dbg={err_dbg}"
            );
        }
    }
    {
        let wrong_http_secret = "WRONG_HTTP_SECRET_LEAK_CHECK_888";
        let mut bad_http = hop2_http.clone();
        bad_http.password = Some(wrong_http_secret.into());
        let bad_route = ChainRouteConfig {
            id: "bad-http-auth".into(),
            name: "Bad-HTTP-Auth".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm.clone()),
                ChainHopConfig::HttpProxy(bad_http),
            ],
            require_encrypted_entry: true,
            expected_exit_country: None,
        };
        let bad_drv = ChainedOutboundDriver::new(bad_route)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true);
        let err = match bad_drv
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
        {
            Ok(_) => panic!("wrong HTTP CONNECT password MUST fail closed"),
            Err(e) => e,
        };
        let err_disp = format!("{err}");
        let err_dbg = format!("{err:?}");
        for leak in [wrong_http_secret, http_user] {
            assert!(
                !err_disp.contains(leak) && !err_dbg.contains(leak),
                "HTTP auth error MUST NOT leak credential '{leak}': disp={err_disp}, dbg={err_dbg}"
            );
        }
    }
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        hits_before_bad_auth,
        "wrong hop credentials MUST reach final echo target 0 times"
    );

    // E. Instant revocation on live 3-hop stream -> 0 trailing bytes & 0x05 RevokeSession teardown!
    {
        let (tx, rx) = oneshot::channel::<()>();
        *eof_signal.lock().unwrap() = Some(tx);

        let mut live = drv_3hop
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
            .expect("live 3-hop dial before revocation");
        live.write_all(b"LIVE-3HOP-BEFORE-REVOKE").await.unwrap();
        let mut echoed = [0u8; 23];
        live.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"LIVE-3HOP-BEFORE-REVOKE");
        assert!(cm_srv.active_streams() >= 1);

        // Trigger instant synchronous revocation!
        drv_3hop.on_gate_revoked("pillar1_instant_revocation");

        // Immediately verify 0 trailing bytes can be written OR read!
        assert!(
            live.write_all(b"TRAILING-MUST-NEVER-PASS").await.is_err(),
            "write after on_gate_revoked MUST fail immediately"
        );
        let mut rbuf = [0u8; 16];
        assert!(
            live.read(&mut rbuf).await.is_err(),
            "read after on_gate_revoked MUST fail immediately"
        );

        // Downstream target MUST receive EOF promptly with EXACTLY 0 trailing bytes!
        tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .expect("downstream target must observe EOF after revocation")
            .unwrap();
        assert_eq!(
            last_conn_bytes.lock().unwrap().as_slice(),
            b"LIVE-3HOP-BEFORE-REVOKE",
            "ZERO trailing bytes may reach downstream target after revocation"
        );

        // Server-side `0x05 RevokeSession` teardown must drop active_streams to 0.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while cm_srv.active_streams() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            cm_srv.active_streams(),
            0,
            "cm-server must tear down all active streams on 0x05 RevokeSession"
        );
    }

    cm_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// PILLAR 2: Multi-Slot Zero Cross-Contamination & Tier Health Fail-Closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pillar2_multi_slot_zero_cross_contamination_and_tier_guard() {
    // Two isolated tagged echo upstreams: Upstream A prefixes "A:", Upstream B prefixes "B:".
    let spawn_tagged_echo = |tag: &'static [u8]| async move {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let mut out = Vec::with_capacity(tag.len() + n);
                        out.extend_from_slice(tag);
                        out.extend_from_slice(&buf[..n]);
                        if sock.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, hits)
    };

    let (echo_a_addr, hits_a) = spawn_tagged_echo(b"UPSTREAM_A:").await;
    let (echo_b_addr, hits_b) = spawn_tagged_echo(b"UPSTREAM_B:").await;

    let (cm_srv_a, node_a) =
        spawn_cm_server_node("node-a", "198.51.100.11", "US", false, Some(echo_a_addr)).await;
    let (cm_srv_b, node_b) =
        spawn_cm_server_node("node-b", "198.51.100.22", "JP", false, Some(echo_b_addr)).await;

    let tmp = TempDir::new().unwrap();
    let cfg = ServiceConfig::for_tests(tmp.path()).expect("ServiceConfig::for_tests");
    let support_dir = cfg.support_dir.clone();
    let svc = GatewayService::start(cfg).await.expect("start GatewayService");
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    // Import BOTH cm-server nodes into CmCoreManager via Console v2 `chain.import`.
    let profile = CmProfile {
        version: 1,
        nodes: vec![node_a, node_b],
        active_node: Some("node-a".into()),
        failover_enabled: false,
    };
    let imp = console
        .rpc(
            "chain.import",
            json!({ "content": serde_json::to_string(&profile).unwrap(), "merge": false }),
        )
        .await;
    assert_eq!(imp["ok"], json!(true), "chain.import failed: {imp}");
    assert_eq!(imp["data"]["node_count"], json!(2));

    // Mark both slot egress IPs as Healthy in the IP hygiene ledger.
    for (ip, cc) in [("198.51.100.11", "US"), ("198.51.100.22", "JP")] {
        let obs = console
            .rpc(
                "ip_hygiene.probe_geo_drift",
                json!({
                    "expected_country": cc,
                    "observation": {
                        "ip": ip,
                        "country": cc,
                        "google_observed_country": cc,
                        "is_datacenter": false,
                        "observed_at_unix_ms": 1700000100000u64,
                        "source": "e2e"
                    }
                }),
            )
            .await;
        assert_eq!(obs["ok"], json!(true));
        assert_eq!(obs["data"]["record"]["state"], json!("healthy"));
    }

    // Create & start `slot-a` (bound to `node-a`) and `slot-b` (bound to `node-b`).
    // Use `standard` tier for the loopback-hosted cm-server traffic slots; `high_risk_clean`
    // tier enforcement against GeoDrifted / Quarantined public egress IPs is verified below.
    let create_a = console
        .rpc(
            "slots.create",
            json!({
                "config": {
                    "slot_id": "slot-a",
                    "name": "Isolated Slot A",
                    "tier": "standard",
                    "listen_port": 0,
                    "node_or_chain_id": "node-a",
                    "policy_pack_id": "privacy_audit",
                    "require_proxy_auth": true,
                    "egress_pin": {
                        "exact_ips": ["198.51.100.11"],
                        "allowed_countries": ["US"],
                        "fail_closed": true
                    }
                }
            }),
        )
        .await;
    assert_eq!(create_a["ok"], json!(true), "create slot-a: {create_a}");

    let create_b = console
        .rpc(
            "slots.create",
            json!({
                "config": {
                    "slot_id": "slot-b",
                    "name": "Isolated Slot B",
                    "tier": "standard",
                    "listen_port": 0,
                    "node_or_chain_id": "node-b",
                    "policy_pack_id": "privacy_audit",
                    "require_proxy_auth": true,
                    "egress_pin": {
                        "exact_ips": ["198.51.100.22"],
                        "allowed_countries": ["JP"],
                        "fail_closed": true
                    }
                }
            }),
        )
        .await;
    assert_eq!(create_b["ok"], json!(true), "create slot-b: {create_b}");

    let start_a = console
        .rpc("slots.start", json!({ "slot_id": "slot-a" }))
        .await;
    assert_eq!(start_a["ok"], json!(true), "start slot-a: {start_a}");
    let port_a: u16 = start_a["data"]["slot"]["bound_addr"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();

    let start_b = console
        .rpc("slots.start", json!({ "slot_id": "slot-b" }))
        .await;
    assert_eq!(start_b["ok"], json!(true), "start slot-b: {start_b}");
    let port_b: u16 = start_b["data"]["slot"]["bound_addr"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(port_a, port_b, "slot-a and slot-b must bind distinct ports");

    // Retrieve distinct per-slot credentials from our isolated tempdir's `0o600` slots.json.
    let creds = read_persisted_slot_credentials(&support_dir);
    let (user_a, pass_a) = creds.get("slot-a").expect("slot-a cred").clone();
    let (user_b, pass_b) = creds.get("slot-b").expect("slot-b cred").clone();
    assert_ne!(user_a, user_b);
    assert_ne!(pass_a, pass_b);

    // 1. Cross-slot credential reuse MUST fail closed (`407` on HTTP, auth reject on SOCKS5) with 0 upstream hits!
    {
        let (_s, resp_ab) = connect_http_connect(
            port_a,
            "api.anthropic.com:443",
            Some((&user_b, &pass_b)),
        )
        .await;
        assert!(
            resp_ab.starts_with("HTTP/1.1 407"),
            "slot-a MUST reject slot-b HTTP creds with 407, got: {resp_ab}"
        );
        assert!(!resp_ab.contains(&pass_b) && !resp_ab.contains(&pass_a));

        let (_s, resp_ba) = connect_http_connect(
            port_b,
            "api.anthropic.com:443",
            Some((&user_a, &pass_a)),
        )
        .await;
        assert!(
            resp_ba.starts_with("HTTP/1.1 407"),
            "slot-b MUST reject slot-a HTTP creds with 407, got: {resp_ba}"
        );

        let (_s, resp_noauth) = connect_http_connect(port_a, "api.anthropic.com:443", None).await;
        assert!(resp_noauth.starts_with("HTTP/1.1 407"));

        let s5_cross = connect_socks5_domain(
            port_a,
            "api.anthropic.com",
            443,
            Some((&user_b, &pass_b)),
        )
        .await;
        assert!(
            s5_cross.is_err(),
            "slot-a MUST reject slot-b SOCKS5 credentials fail-closed"
        );

        assert_eq!(hits_a.load(Ordering::SeqCst), 0);
        assert_eq!(hits_b.load(Ordering::SeqCst), 0);
    }

    // 2. Concurrent isolated live streams on `slot-a` (Upstream A) and `slot-b` (Upstream B)
    //    -> revoking `slot-b` via Console v2 `slots.revoke` immediately kills `slot-b`
    //    while `slot-a` stays 100% live and keeps transferring bytes!
    {
        let (mut stream_a, resp_a) = connect_http_connect(
            port_a,
            "api.anthropic.com:443",
            Some((&user_a, &pass_a)),
        )
        .await;
        assert!(resp_a.starts_with("HTTP/1.1 200"), "slot-a 200: {resp_a}");

        let (mut stream_b, resp_b) = connect_http_connect(
            port_b,
            "api.anthropic.com:443",
            Some((&user_b, &pass_b)),
        )
        .await;
        assert!(resp_b.starts_with("HTTP/1.1 200"), "slot-b 200: {resp_b}");

        let hello = build_synthetic_tls_client_hello("api.anthropic.com");

        stream_a.write_all(&hello).await.unwrap();
        let mut rep_a = vec![0u8; b"UPSTREAM_A:".len() + hello.len()];
        stream_a.read_exact(&mut rep_a).await.unwrap();
        assert!(
            rep_a.starts_with(b"UPSTREAM_A:"),
            "slot-a MUST route exclusively to Upstream A"
        );
        assert_eq!(&rep_a[b"UPSTREAM_A:".len()..], hello.as_slice());

        stream_b.write_all(&hello).await.unwrap();
        let mut rep_b = vec![0u8; b"UPSTREAM_B:".len() + hello.len()];
        stream_b.read_exact(&mut rep_b).await.unwrap();
        assert!(
            rep_b.starts_with(b"UPSTREAM_B:"),
            "slot-b MUST route exclusively to Upstream B"
        );
        assert_eq!(&rep_b[b"UPSTREAM_B:".len()..], hello.as_slice());

        assert_eq!(hits_a.load(Ordering::SeqCst), 1);
        assert_eq!(hits_b.load(Ordering::SeqCst), 1);
        assert!(cm_srv_a.active_streams() >= 1);
        assert!(cm_srv_b.active_streams() >= 1);

        // Revoke ONLY `slot-b` via Console v2 `slots.revoke`!
        let rev_b = console
            .rpc(
                "slots.revoke",
                json!({ "slot_id": "slot-b", "reason": "pillar2_isolated_revoke" }),
            )
            .await;
        assert_eq!(rev_b["ok"], json!(true), "slots.revoke failed: {rev_b}");
        assert_eq!(rev_b["data"]["slot"]["status"], json!("revoked"));

        // `slot-b`'s active stream MUST terminate immediately!
        let mut probe_b = [0u8; 32];
        let res_b = tokio::time::timeout(Duration::from_secs(2), stream_b.read(&mut probe_b))
            .await
            .expect("slot-b stream must terminate promptly on revoke");
        assert!(
            matches!(res_b, Ok(0) | Err(_)),
            "slot-b must close on revoke, got: {res_b:?}"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while cm_srv_b.active_streams() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            cm_srv_b.active_streams(),
            0,
            "cm_srv_b must drop to 0 active streams after slot-b revoke"
        );

        // `slot-a`'s EXISTING active stream MUST remain 100% live and transfer more bytes!
        let payload2 = b"SLOT-A-STILL-100-PERCENT-LIVE";
        stream_a.write_all(payload2).await.unwrap();
        let mut rep_a2 = vec![0u8; b"UPSTREAM_A:".len() + payload2.len()];
        tokio::time::timeout(Duration::from_secs(2), stream_a.read_exact(&mut rep_a2))
            .await
            .expect("slot-a must remain live after slot-b revoke")
            .expect("slot-a read exact");
        assert_eq!(&rep_a2[b"UPSTREAM_A:".len()..], payload2);

        // New SOCKS5 RFC 1929 connection to `slot-a` with `cred_a` also succeeds!
        let mut s5_a = connect_socks5_domain(
            port_a,
            "api.anthropic.com",
            443,
            Some((&user_a, &pass_a)),
        )
        .await
        .expect("slot-a SOCKS5 must remain live");
        s5_a.write_all(&hello).await.unwrap();
        let mut s5_rep = vec![0u8; b"UPSTREAM_A:".len() + hello.len()];
        s5_a.read_exact(&mut s5_rep).await.unwrap();
        assert!(s5_rep.starts_with(b"UPSTREAM_A:"));
    }

    // 3. `HighRiskClean` slot MUST refuse `GeoDrifted` and `Quarantined` IPs on BOTH `slots.create` and `slots.start`!
    {
        // Mark 203.0.113.91 as GeoDrifted.
        let drift_resp = console
            .rpc(
                "ip_hygiene.probe_geo_drift",
                json!({
                    "expected_country": "US",
                    "observation": {
                        "ip": "203.0.113.91",
                        "country": "US",
                        "google_observed_country": "HK",
                        "google_domain_redirect": "www.google.com.hk",
                        "observed_at_unix_ms": 1700000105000u64,
                        "source": "e2e"
                    }
                }),
            )
            .await;
        assert_eq!(drift_resp["data"]["record"]["state"], json!("geo_drifted"));

        // Mark 203.0.113.92 as Quarantined.
        let quar_resp = console
            .rpc(
                "ip_hygiene.quarantine",
                json!({
                    "ip": "203.0.113.92",
                    "reason": "e2e quarantine test",
                    "cooldown_days": 14
                }),
            )
            .await;
        assert_eq!(quar_resp["data"]["record"]["state"], json!("quarantined"));

        // `slots.create` refuses GeoDrifted IP on HighRiskClean.
        let bad_drift = console
            .rpc(
                "slots.create",
                json!({
                    "config": {
                        "slot_id": "bad-drift-slot",
                        "name": "Bad Drift Slot",
                        "tier": "high_risk_clean",
                        "listen_port": 0,
                        "egress_pin": { "exact_ips": ["203.0.113.91"], "fail_closed": true }
                    }
                }),
            )
            .await;
        assert_eq!(
            bad_drift["ok"],
            json!(false),
            "HighRiskClean slots.create MUST refuse GeoDrifted IP: {bad_drift}"
        );
        assert!(
            bad_drift["error"]
                .as_str()
                .unwrap_or("")
                .contains("GeoDrifted"),
            "expected GeoDrifted refusal reason, got: {bad_drift}"
        );

        // `slots.create` refuses Quarantined IP on HighRiskClean.
        let bad_quar = console
            .rpc(
                "slots.create",
                json!({
                    "config": {
                        "slot_id": "bad-quar-slot",
                        "name": "Bad Quarantined Slot",
                        "tier": "high_risk_clean",
                        "listen_port": 0,
                        "egress_pin": { "exact_ips": ["203.0.113.92"], "fail_closed": true }
                    }
                }),
            )
            .await;
        assert_eq!(
            bad_quar["ok"],
            json!(false),
            "HighRiskClean slots.create MUST refuse Quarantined IP: {bad_quar}"
        );
        assert!(
            bad_quar["error"]
                .as_str()
                .unwrap_or("")
                .contains("Quarantined"),
            "expected Quarantined refusal reason, got: {bad_quar}"
        );

        // Merge a public-IP node for 203.0.113.93, mark it Healthy, create HighRiskClean slot,
        // then quarantine 203.0.113.93 BEFORE `slots.start` and verify `slots.start` fails closed!
        let merge_93 = console
            .rpc(
                "chain.import",
                json!({
                    "content": "socks5h://u93:p93@203.0.113.93:1080#res-93",
                    "merge": true
                }),
            )
            .await;
        assert_eq!(merge_93["ok"], json!(true), "merge res-93: {merge_93}");

        let healthy_93 = console
            .rpc(
                "ip_hygiene.probe_geo_drift",
                json!({
                    "expected_country": "US",
                    "observation": {
                        "ip": "203.0.113.93",
                        "country": "US",
                        "google_observed_country": "US",
                        "is_datacenter": false,
                        "observed_at_unix_ms": 1700000106000u64,
                        "source": "e2e"
                    }
                }),
            )
            .await;
        assert_eq!(healthy_93["data"]["record"]["state"], json!("healthy"));

        let created_93 = console
            .rpc(
                "slots.create",
                json!({
                    "config": {
                        "slot_id": "later-quar-slot",
                        "name": "Later Quarantined Slot",
                        "tier": "high_risk_clean",
                        "listen_port": 0,
                        "node_or_chain_id": "res-93",
                        "egress_pin": { "exact_ips": ["203.0.113.93"], "fail_closed": true }
                    }
                }),
            )
            .await;
        assert_eq!(created_93["ok"], json!(true), "create later-quar-slot: {created_93}");

        let quar_93 = console
            .rpc(
                "ip_hygiene.quarantine",
                json!({
                    "ip": "203.0.113.93",
                    "reason": "quarantined before start",
                    "cooldown_days": 14
                }),
            )
            .await;
        assert_eq!(quar_93["ok"], json!(true));

        let start_93 = console
            .rpc("slots.start", json!({ "slot_id": "later-quar-slot" }))
            .await;
        assert_eq!(
            start_93["ok"],
            json!(false),
            "HighRiskClean slots.start MUST refuse newly Quarantined IP: {start_93}"
        );
        assert!(
            start_93["error"]
                .as_str()
                .unwrap_or("")
                .contains("Quarantined"),
            "expected Quarantined refusal reason on slots.start, got: {start_93}"
        );
    }

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
    cm_srv_a.shutdown().await;
    cm_srv_b.shutdown().await;
}

// ---------------------------------------------------------------------------
// PILLAR 3: Fail-Closed Egress Pinning Matrix via Console v2 RPCs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pillar3_egress_pinning_fail_closed_matrix() {
    let tmp = TempDir::new().unwrap();
    let cfg = ServiceConfig::for_tests(tmp.path()).expect("ServiceConfig::for_tests");
    let svc = GatewayService::start(cfg).await.expect("start GatewayService");
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    let has_violation = |resp: &Value, code: &str| -> bool {
        resp["data"]["violations"]
            .as_array()
            .map(|arr| arr.iter().any(|v| v["code"] == code))
            .unwrap_or(false)
    };

    // 1. Exact IP match vs mismatch (`E_IP_NOT_PINNED`)
    {
        let set = console
            .rpc(
                "egress.pin_set",
                json!({
                    "policy": {
                        "exact_ips": ["198.51.100.42"],
                        "fail_closed": true
                    }
                }),
            )
            .await;
        assert_eq!(set["ok"], json!(true), "pin_set exact_ips: {set}");

        let ok_eval = console
            .rpc(
                "egress.evaluate",
                json!({
                    "observation": { "ip": "198.51.100.42", "source": "e2e" }
                }),
            )
            .await;
        assert_eq!(ok_eval["data"]["allowed"], json!(true));

        let bad_eval = console
            .rpc(
                "egress.evaluate",
                json!({
                    "observation": { "ip": "198.51.100.99", "source": "e2e" }
                }),
            )
            .await;
        assert_eq!(bad_eval["data"]["allowed"], json!(false));
        assert!(
            has_violation(&bad_eval, "E_IP_NOT_PINNED"),
            "expected E_IP_NOT_PINNED, got: {bad_eval}"
        );
    }

    // 2. IPv4 CIDR, IPv6 CIDR, and `::ffff:` IPv4-mapped IPv6 normalization (`E_CIDR_MISMATCH`)
    {
        let set = console
            .rpc(
                "egress.pin_set",
                json!({
                    "policy": {
                        "allowed_cidrs": ["198.51.100.0/24", "2001:db8:abcd::/48"],
                        "fail_closed": true
                    }
                }),
            )
            .await;
        assert_eq!(set["ok"], json!(true), "pin_set cidrs: {set}");

        for allowed_ip in [
            "198.51.100.77",
            "::ffff:198.51.100.77",
            "2001:db8:abcd:0001::42",
        ] {
            let ev = console
                .rpc(
                    "egress.evaluate",
                    json!({ "observation": { "ip": allowed_ip, "source": "e2e" } }),
                )
                .await;
            assert_eq!(
                ev["data"]["allowed"],
                json!(true),
                "IP {allowed_ip} must match allowed_cidrs: {ev}"
            );
        }

        for denied_ip in [
            "203.0.113.10",
            "::ffff:203.0.113.10",
            "2001:db8:ffff::1",
        ] {
            let ev = console
                .rpc(
                    "egress.evaluate",
                    json!({ "observation": { "ip": denied_ip, "source": "e2e" } }),
                )
                .await;
            assert_eq!(ev["data"]["allowed"], json!(false));
            assert!(
                has_violation(&ev, "E_CIDR_MISMATCH"),
                "IP {denied_ip} must emit E_CIDR_MISMATCH: {ev}"
            );
        }
    }

    // 3. ASN match vs mismatch (`E_ASN_MISMATCH`)
    {
        let set = console
            .rpc(
                "egress.pin_set",
                json!({
                    "policy": {
                        "allowed_asns": ["AS7922"],
                        "fail_closed": true
                    }
                }),
            )
            .await;
        assert_eq!(set["ok"], json!(true));

        for ok_asn in ["AS7922", "as7922", "7922"] {
            let ev = console
                .rpc(
                    "egress.evaluate",
                    json!({ "observation": { "asn": ok_asn, "source": "e2e" } }),
                )
                .await;
            assert_eq!(ev["data"]["allowed"], json!(true), "asn {ok_asn}: {ev}");
        }

        let bad_asn = console
            .rpc(
                "egress.evaluate",
                json!({ "observation": { "asn": "AS13335", "source": "e2e" } }),
            )
            .await;
        assert_eq!(bad_asn["data"]["allowed"], json!(false));
        assert!(
            has_violation(&bad_asn, "E_ASN_MISMATCH"),
            "expected E_ASN_MISMATCH: {bad_asn}"
        );
    }

    // 4. DNS country mismatch (`E_DNS_GEO_MISMATCH`)
    {
        let set = console
            .rpc(
                "egress.pin_set",
                json!({
                    "policy": {
                        "allowed_countries": ["US"],
                        "require_dns_country_match": true,
                        "fail_closed": true
                    }
                }),
            )
            .await;
        assert_eq!(set["ok"], json!(true));

        let ok_dns = console
            .rpc(
                "egress.evaluate",
                json!({
                    "observation": {
                        "country": "US",
                        "dns_resolver_countries": ["US"],
                        "source": "e2e"
                    }
                }),
            )
            .await;
        assert_eq!(ok_dns["data"]["allowed"], json!(true));

        let bad_dns = console
            .rpc(
                "egress.evaluate",
                json!({
                    "observation": {
                        "country": "US",
                        "dns_resolver_countries": ["US", "HK"],
                        "source": "e2e"
                    }
                }),
            )
            .await;
        assert_eq!(bad_dns["data"]["allowed"], json!(false));
        assert!(
            has_violation(&bad_dns, "E_DNS_GEO_MISMATCH"),
            "expected E_DNS_GEO_MISMATCH: {bad_dns}"
        );
    }

    // 5. Google `.hk` and `CN` geo-drift (`E_GOOGLE_GEO_DRIFT`)
    {
        let set = console
            .rpc(
                "egress.pin_set",
                json!({
                    "policy": {
                        "allowed_countries": ["US"],
                        "require_google_geo_match": true,
                        "fail_closed": true
                    }
                }),
            )
            .await;
        assert_eq!(set["ok"], json!(true));

        let hk_drift = console
            .rpc(
                "egress.evaluate",
                json!({
                    "observation": {
                        "country": "US",
                        "google_observed_country": "HK",
                        "google_domain_redirect": "www.google.com.hk",
                        "source": "e2e"
                    }
                }),
            )
            .await;
        assert_eq!(hk_drift["data"]["allowed"], json!(false));
        assert!(
            has_violation(&hk_drift, "E_GOOGLE_GEO_DRIFT"),
            "expected E_GOOGLE_GEO_DRIFT for .hk: {hk_drift}"
        );

        let cn_drift = console
            .rpc(
                "egress.evaluate",
                json!({
                    "observation": {
                        "country": "US",
                        "google_domain_redirect": "https://www.google.cn/",
                        "source": "e2e"
                    }
                }),
            )
            .await;
        assert_eq!(cn_drift["data"]["allowed"], json!(false));
        assert!(
            has_violation(&cn_drift, "E_GOOGLE_GEO_DRIFT"),
            "expected E_GOOGLE_GEO_DRIFT for google.cn: {cn_drift}"
        );
    }

    // 6. Missing fields fail-closed (`E_EGRESS_DATA_MISSING`)
    {
        let set = console
            .rpc(
                "egress.pin_set",
                json!({
                    "policy": {
                        "exact_ips": ["198.51.100.42"],
                        "allowed_asns": ["AS7922"],
                        "allowed_countries": ["US"],
                        "require_dns_country_match": true,
                        "require_google_geo_match": true,
                        "forbid_datacenter": true,
                        "fail_closed": true
                    }
                }),
            )
            .await;
        assert_eq!(set["ok"], json!(true));

        let missing = console
            .rpc("egress.evaluate", json!({ "observation": {} }))
            .await;
        assert_eq!(missing["data"]["allowed"], json!(false));
        assert!(
            has_violation(&missing, "E_EGRESS_DATA_MISSING"),
            "empty observation MUST fail closed with E_EGRESS_DATA_MISSING: {missing}"
        );
    }

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
}

// ---------------------------------------------------------------------------
// PILLAR 4: Anti-Location Shield, Policy Packs & SNI Domain Fronting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pillar4_anti_location_shield_policy_packs_and_sni_fronting() {
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_hits_srv = Arc::clone(&echo_hits);
    let echo_bytes = Arc::new(AtomicUsize::new(0));
    let echo_bytes_srv = Arc::clone(&echo_bytes);

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            echo_hits_srv.fetch_add(1, Ordering::SeqCst);
            let bytes_ctr = Arc::clone(&echo_bytes_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    bytes_ctr.fetch_add(n, Ordering::SeqCst);
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let (cm_srv, node_cfg) =
        spawn_cm_server_node("shield-us-01", "198.51.100.77", "US", false, Some(echo_addr)).await;

    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(SystemMonotonicClock::new());
    let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("ServiceConfig::for_tests");
    cfg.clock = clock.clone();
    cfg.experimental_builtin_allowed = true;

    let svc = GatewayService::start(cfg).await.expect("start GatewayService");
    let gw_port = svc.app_port();
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    // Import cm-server node, switch to `builtin_app_only`, and admit gateway Gate.
    let profile = CmProfile {
        version: 1,
        nodes: vec![node_cfg],
        active_node: Some("shield-us-01".into()),
        failover_enabled: false,
    };
    let imp = console
        .rpc(
            "proxy.cm_import",
            json!({ "content": serde_json::to_string(&profile).unwrap() }),
        )
        .await;
    assert_eq!(imp["ok"], json!(true), "proxy.cm_import: {imp}");
    let gen0 = imp["data"]["generation"].as_u64().unwrap();

    let mode_set = console
        .rpc(
            "proxy.set_mode",
            json!({
                "expected_generation": gen0,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true
            }),
        )
        .await;
    assert_eq!(mode_set["ok"], json!(true), "proxy.set_mode: {mode_set}");

    // Admit gateway via PolicyEngine heartbeat + VPN + 2x proxy health.
    svc.backend().ingest_helper_heartbeat(HelperHeartbeat {
        seq: 1,
        checked_monotonic_ns: clock.now_ns(),
        ok: true,
        reason: None,
        pf_ok: true,
        process_count: 1,
        recheck_ps: false,
        santa: None,
        updates: None,
        mihomo: None,
    });
    let digest = svc.cm_core().digest_v2().unwrap();
    let cm_epoch = format!("cm-core:shield-us-01:{digest}");
    let cur_gen = svc.backend().step_policy_event(Event::Tick).generation;
    svc.backend().step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some(APP_SCOPE.to_string()),
        route_key: Some(cm_epoch.clone()),
        managed_epoch: Some(cm_epoch.clone()),
        generation: Some(cur_gen),
        exit_ip: Some("198.51.100.77".into()),
        exit_country: Some("US".into()),
        reason: "VPN ok".into(),
    });
    for _ in 0..2 {
        svc.backend().step_policy_event(Event::ProxyProbeStart {
            generation: Some(cur_gen),
            route_key: Some(cm_epoch.clone()),
            retry: false,
        });
        svc.backend().step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(cur_gen),
            route_key: Some(cm_epoch.clone()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(10),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert!(svc.gate().is_permitted_now());

    // 1. Zero-MITM Anti-Location-Poisoning Shield blocking BEFORE upstream dial (0 upstream bytes!).
    let lvl_std = console
        .rpc("shield.set_level", json!({ "level": "standard" }))
        .await;
    assert_eq!(lvl_std["ok"], json!(true));
    assert_eq!(lvl_std["data"]["level"], json!("standard"));

    for target in [
        "locationreporting-pa.googleapis.com:443", // Google GLS
        "gs-loc.apple.com:443",                    // Apple CoreLocation
        "stun.l.google.com:19302",                 // WebRTC STUN domain + port
        "turn.example.com:3478",                   // WebRTC STUN/TURN port
    ] {
        let (_s, resp) = connect_http_connect(gw_port, target, None).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "location telemetry target {target} MUST be blocked with 403, got: {resp}"
        );
    }
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        0,
        "blocked location telemetry MUST hit upstream 0 times"
    );
    assert_eq!(
        echo_bytes.load(Ordering::SeqCst),
        0,
        "blocked location telemetry MUST transmit 0 bytes to upstream"
    );

    let snap = console.rpc("traffic.snapshot", json!({ "limit": 50 })).await;
    assert_eq!(snap["ok"], json!(true));
    assert_eq!(
        snap["data"]["location_telemetry_blocked_total"],
        json!(4),
        "traffic.snapshot must increment location_telemetry_blocked_total: {snap}"
    );

    let sh_status = console.rpc("shield.status", json!({})).await;
    assert_eq!(sh_status["ok"], json!(true));
    assert_eq!(sh_status["data"]["status"]["blocked_total"], json!(4));
    assert_eq!(sh_status["data"]["status"]["zero_mitm_verified"], json!(true));
    assert!(
        sh_status["data"]["status"]["blocked_by_category"]["google_gls"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        sh_status["data"]["status"]["blocked_by_category"]["apple_location"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        sh_status["data"]["status"]["blocked_by_category"]["webrtc_stun_turn"]
            .as_u64()
            .unwrap()
            >= 2
    );

    // Confirm `maps.googleapis.com` passes in `standard` (1 upstream hit) and blocks in `paranoid` (0 extra hits)!
    {
        let (mut s, resp) = connect_http_connect(gw_port, "maps.googleapis.com:443", None).await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let hello = build_synthetic_tls_client_hello("maps.googleapis.com");
        s.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello);
    }
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1);

    let lvl_para = console
        .rpc("shield.set_level", json!({ "level": "paranoid" }))
        .await;
    assert_eq!(lvl_para["ok"], json!(true));
    assert_eq!(lvl_para["data"]["level"], json!("paranoid"));

    let (_s, resp_maps_para) =
        connect_http_connect(gw_port, "maps.googleapis.com:443", None).await;
    assert!(
        resp_maps_para.starts_with("HTTP/1.1 403"),
        "paranoid shield MUST block maps.googleapis.com: {resp_maps_para}"
    );
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1);

    let snap2 = console.rpc("traffic.snapshot", json!({ "limit": 50 })).await;
    assert_eq!(snap2["data"]["location_telemetry_blocked_total"], json!(5));

    // 2. Policy Packs: `policy_packs.list` returns all 5 packs; `policy_packs.apply` switches mode/rules!
    let packs = console.rpc("policy_packs.list", json!({})).await;
    assert_eq!(packs["ok"], json!(true));
    let pack_ids: Vec<&str> = packs["data"]["packs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(pack_ids.len(), 5, "must expose all 5 policy packs");
    for expected_id in [
        "claude_ai_strict",
        "cross_border_ecommerce",
        "ai_multi_provider",
        "privacy_audit",
        "custom",
    ] {
        assert!(
            pack_ids.contains(&expected_id),
            "missing policy pack {expected_id} in {pack_ids:?}"
        );
    }

    // Apply `cross_border_ecommerce`: paranoid anti-location + allow_list ecommerce rules (blocks api.anthropic.com!).
    let apply_ec = console
        .rpc(
            "policy_packs.apply",
            json!({ "pack_id": "cross_border_ecommerce" }),
        )
        .await;
    assert_eq!(apply_ec["ok"], json!(true), "apply ecommerce: {apply_ec}");
    assert_eq!(
        apply_ec["data"]["policy"]["anti_location_level"],
        json!("paranoid")
    );
    assert_eq!(apply_ec["data"]["policy"]["mode"], json!("allow_list"));

    // Under `cross_border_ecommerce`, `api.anthropic.com` MUST be blocked (403, 0 upstream hits)!
    let hits_before_ec_check = echo_hits.load(Ordering::SeqCst);
    {
        let (_s, resp) = connect_http_connect(gw_port, "api.anthropic.com:443", None).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "cross_border_ecommerce MUST block api.anthropic.com: {resp}"
        );
    }
    assert_eq!(echo_hits.load(Ordering::SeqCst), hits_before_ec_check);

    // Under `cross_border_ecommerce`, `sellercentral.amazon.com` MUST be allowed!
    {
        let (mut s, resp) =
            connect_http_connect(gw_port, "sellercentral.amazon.com:443", None).await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let hello = build_synthetic_tls_client_hello("sellercentral.amazon.com");
        s.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello);
    }
    assert_eq!(echo_hits.load(Ordering::SeqCst), hits_before_ec_check + 1);

    // Apply `claude_ai_strict`: `api.anthropic.com` is NOW allowed, while `sellercentral.amazon.com` is blocked!
    let apply_claude = console
        .rpc(
            "policy_packs.apply",
            json!({ "pack_id": "claude_ai_strict" }),
        )
        .await;
    assert_eq!(apply_claude["ok"], json!(true));
    assert_eq!(
        apply_claude["data"]["policy"]["anti_location_level"],
        json!("standard")
    );

    {
        let (mut s, resp) = connect_http_connect(gw_port, "api.anthropic.com:443", None).await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let hello = build_synthetic_tls_client_hello("api.anthropic.com");
        s.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello);
    }
    {
        let (_s, resp) =
            connect_http_connect(gw_port, "sellercentral.amazon.com:443", None).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "claude_ai_strict MUST block sellercentral.amazon.com: {resp}"
        );
    }

    // 3. TLS ClientHello SNI Domain Fronting (`CONNECT example.com:443` with SNI `evil.example`)
    //    MUST kill the flow BEFORE upstream dial with 0 upstream bytes!
    let apply_audit = console
        .rpc("policy_packs.apply", json!({ "pack_id": "privacy_audit" }))
        .await;
    assert_eq!(apply_audit["ok"], json!(true));

    let hits_before_sni = echo_hits.load(Ordering::SeqCst);
    let bytes_before_sni = echo_bytes.load(Ordering::SeqCst);
    {
        let (mut s, resp) = connect_http_connect(gw_port, "example.com:443", None).await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let evil_hello = build_synthetic_tls_client_hello("evil.example");
        s.write_all(&evil_hello).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .expect("SNI mismatch must close immediately")
            .unwrap_or(0);
        assert_eq!(n, 0, "SNI mismatch must echo 0 bytes and close");
    }
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        hits_before_sni,
        "SNI domain fronting MUST NOT dial upstream"
    );
    assert_eq!(
        echo_bytes.load(Ordering::SeqCst),
        bytes_before_sni,
        "SNI domain fronting MUST transmit 0 bytes to upstream"
    );

    let snap_final = console.rpc("traffic.snapshot", json!({ "limit": 50 })).await;
    let flows = snap_final["data"]["flows"].as_array().unwrap();
    assert!(
        flows
            .iter()
            .any(|f| f["verdict"] == "blocked_sni_mismatch" && f["host"] == "example.com"),
        "traffic.snapshot must record blocked_sni_mismatch for example.com"
    );

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
    cm_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// PILLAR 5: IP Hygiene & Official Geo-Correction Dossier Full Lifecycle
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pillar5_ip_hygiene_and_official_correction_dossier_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let cfg = ServiceConfig::for_tests(tmp.path()).expect("ServiceConfig::for_tests");
    let svc = GatewayService::start(cfg).await.expect("start GatewayService");
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    let target_ip = "198.51.100.55";

    // 1. Live `ip_hygiene.probe_geo_drift` without `cfc-checks` MUST honestly return `unavailable` (never fakes clean!).
    let unavail = console
        .rpc(
            "ip_hygiene.probe_geo_drift",
            json!({ "expected_country": "US" }),
        )
        .await;
    assert_eq!(unavail["ok"], json!(true));
    assert_eq!(unavail["data"]["ok"], json!(false));
    assert_eq!(unavail["data"]["available"], json!(false));
    assert_eq!(unavail["data"]["status"], json!("unavailable"));

    // 2. Explicit geo-drift observation (US egress IP redirected to google.com.hk) -> `geo_drifted`.
    let drifted = console
        .rpc(
            "ip_hygiene.probe_geo_drift",
            json!({
                "expected_country": "US",
                "observation": {
                    "ip": target_ip,
                    "country": "US",
                    "google_observed_country": "HK",
                    "google_domain_redirect": "www.google.com.hk",
                    "cloudflare_country": "US",
                    "ipinfo_country": "US",
                    "mullvad_country": "US",
                    "dns_resolver_countries": ["US"],
                    "observed_at_unix_ms": 1700000200000u64,
                    "source": "e2e"
                }
            }),
        )
        .await;
    assert_eq!(drifted["ok"], json!(true));
    assert_eq!(drifted["data"]["drift_detected"], json!(true));
    assert_eq!(drifted["data"]["record"]["state"], json!("geo_drifted"));

    // 3. Quarantine the drifted IP (`cooldown_days: 14`).
    let quar = console
        .rpc(
            "ip_hygiene.quarantine",
            json!({
                "ip": target_ip,
                "reason": "Google geo-drifted to .com.hk",
                "cooldown_days": 14
            }),
        )
        .await;
    assert_eq!(quar["ok"], json!(true));
    assert_eq!(quar["data"]["record"]["state"], json!("quarantined"));
    assert!(quar["data"]["record"]["cooldown_until_unix_ms"]
        .as_u64()
        .unwrap()
        > 0);

    // 4. Refuse `HighRiskClean` binding while Quarantined.
    let refused_quar = console
        .rpc(
            "slots.create",
            json!({
                "config": {
                    "slot_id": "hygiene-clean-slot",
                    "name": "Hygiene Clean Slot",
                    "tier": "high_risk_clean",
                    "listen_port": 0,
                    "egress_pin": { "exact_ips": [target_ip], "fail_closed": true }
                }
            }),
        )
        .await;
    assert_eq!(
        refused_quar["ok"],
        json!(false),
        "HighRiskClean MUST refuse quarantined IP: {refused_quar}"
    );

    // 5. Generate Official Geo-Correction Dossier & verify all 4 official provider URLs + honest disclaimer!
    let dossier_resp = console
        .rpc(
            "ip_hygiene.correction_dossier",
            json!({
                "ip": target_ip,
                "expected_country": "US",
                "expected_city": "San Jose",
                "observation": {
                    "ip": target_ip,
                    "country": "US",
                    "google_observed_country": "HK",
                    "google_domain_redirect": "www.google.com.hk",
                    "cloudflare_country": "US",
                    "ipinfo_country": "US",
                    "observed_at_unix_ms": 1700000201000u64,
                    "source": "e2e"
                }
            }),
        )
        .await;
    assert_eq!(dossier_resp["ok"], json!(true), "dossier: {dossier_resp}");
    let dossier = &dossier_resp["data"]["dossier"];
    assert_eq!(dossier["discrepancy_detected"], json!(true));

    let urls: Vec<&str> = dossier["official_links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["url"].as_str().unwrap())
        .collect();
    assert!(
        urls.iter()
            .any(|u| u.contains("support.google.com/websearch/workflow/9308722")),
        "dossier missing official Google IP correction URL: {urls:?}"
    );
    assert!(
        urls.iter().any(|u| u.contains("support.maxmind.com")),
        "dossier missing official MaxMind correction URL: {urls:?}"
    );
    assert!(
        urls.iter().any(|u| u.contains("ipinfo.io/corrections")),
        "dossier missing official IPinfo correction URL: {urls:?}"
    );
    assert!(
        urls.iter()
            .any(|u| u.contains("ip2location.com/data-correction")),
        "dossier missing official IP2Location correction URL: {urls:?}"
    );
    let disclaimer = dossier["honest_disclaimer"].as_str().unwrap();
    assert!(
        disclaimer.contains("NEVER performs fake-GPS")
            && disclaimer.contains("automated Google form submission")
            && disclaimer.contains("adversarial search scraping"),
        "honest disclaimer missing required boundary disclosures: {disclaimer}"
    );

    // 6. Record official submissions (`ip_hygiene.record_submission`).
    for (provider, note) in [
        ("Google IP Problem Report", "Submitted manual dossier #G-101"),
        ("MaxMind GeoIP", "Submitted manual ticket #MM-202"),
    ] {
        let sub = console
            .rpc(
                "ip_hygiene.record_submission",
                json!({
                    "ip": target_ip,
                    "provider": provider,
                    "reference_note": note
                }),
            )
            .await;
        assert_eq!(sub["ok"], json!(true));
    }
    let listed = console
        .rpc("ip_hygiene.list", json!({ "ip": target_ip }))
        .await;
    assert_eq!(listed["ok"], json!(true));
    assert_eq!(
        listed["data"]["records"][0]["correction_submissions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 7. Early release BEFORE cooldown elapses MUST fail closed!
    let early_rel = console
        .rpc("ip_hygiene.release_quarantine", json!({ "ip": target_ip }))
        .await;
    assert_eq!(
        early_rel["ok"],
        json!(false),
        "release_quarantine before 14d cooldown MUST fail closed: {early_rel}"
    );

    // Simulate 14-day cooldown elapsed in ledger state, then invoke real Console v2 `ip_hygiene.release_quarantine`!
    {
        let mut guard = svc.ip_hygiene().lock().unwrap();
        let rec = guard
            .records
            .get_mut(target_ip)
            .expect("target_ip record exists");
        rec.cooldown_until_unix_ms = Some(1); // elapsed
    }

    let released = console
        .rpc("ip_hygiene.release_quarantine", json!({ "ip": target_ip }))
        .await;
    assert_eq!(released["ok"], json!(true), "release after cooldown: {released}");
    assert_eq!(
        released["data"]["record"]["state"],
        json!("recovery_pending"),
        "release_quarantine MUST transition strictly to RecoveryPending, NEVER directly to Healthy!"
    );
    assert_eq!(
        released["data"]["record"]["consecutive_clean_checks"],
        json!(0)
    );

    // HighRiskClean MUST STILL refuse binding while in `RecoveryPending`!
    let refused_pending = console
        .rpc(
            "slots.create",
            json!({
                "config": {
                    "slot_id": "hygiene-clean-slot",
                    "name": "Hygiene Clean Slot",
                    "tier": "high_risk_clean",
                    "listen_port": 0,
                    "egress_pin": { "exact_ips": [target_ip], "fail_closed": true }
                }
            }),
        )
        .await;
    assert_eq!(
        refused_pending["ok"],
        json!(false),
        "HighRiskClean MUST refuse RecoveryPending IP: {refused_pending}"
    );

    // 8. 1st clean check -> STILL `recovery_pending` (`consecutive_clean_checks == 1`)!
    let clean_check_1 = console
        .rpc(
            "ip_hygiene.probe_geo_drift",
            json!({
                "expected_country": "US",
                "observation": {
                    "ip": target_ip,
                    "country": "US",
                    "google_observed_country": "US",
                    "google_domain_redirect": "www.google.com",
                    "is_datacenter": false,
                    "observed_at_unix_ms": 1700000300000u64,
                    "source": "e2e"
                }
            }),
        )
        .await;
    assert_eq!(clean_check_1["ok"], json!(true));
    assert_eq!(
        clean_check_1["data"]["record"]["state"],
        json!("recovery_pending"),
        "single clean check MUST NOT graduate RecoveryPending to Healthy"
    );
    assert_eq!(
        clean_check_1["data"]["record"]["consecutive_clean_checks"],
        json!(1)
    );

    // 9. 2nd consecutive clean check -> graduates to `healthy` (`consecutive_clean_checks == 2`)!
    let clean_check_2 = console
        .rpc(
            "ip_hygiene.probe_geo_drift",
            json!({
                "expected_country": "US",
                "observation": {
                    "ip": target_ip,
                    "country": "US",
                    "google_observed_country": "US",
                    "google_domain_redirect": "www.google.com",
                    "is_datacenter": false,
                    "observed_at_unix_ms": 1700000400000u64,
                    "source": "e2e"
                }
            }),
        )
        .await;
    assert_eq!(clean_check_2["ok"], json!(true));
    assert_eq!(
        clean_check_2["data"]["record"]["state"],
        json!("healthy"),
        "2nd consecutive clean check MUST graduate RecoveryPending -> Healthy"
    );
    assert_eq!(
        clean_check_2["data"]["record"]["consecutive_clean_checks"],
        json!(2)
    );

    // 10. NOW `HighRiskClean` slot creation succeeds!
    let created_ok = console
        .rpc(
            "slots.create",
            json!({
                "config": {
                    "slot_id": "hygiene-clean-slot",
                    "name": "Hygiene Clean Slot",
                    "tier": "high_risk_clean",
                    "listen_port": 0,
                    "egress_pin": { "exact_ips": [target_ip], "fail_closed": true }
                }
            }),
        )
        .await;
    assert_eq!(
        created_ok["ok"],
        json!(true),
        "graduated Healthy IP MUST be accepted on HighRiskClean slot: {created_ok}"
    );

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
}

// ---------------------------------------------------------------------------
// PILLAR 6: Zero-Secret Leak Audit & `0o600` Atomic Persistence Audit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pillar6_zero_secret_leak_audit_and_0600_atomic_persistence() {
    let tmp = TempDir::new().unwrap();
    let cfg = ServiceConfig::for_tests(tmp.path()).expect("ServiceConfig::for_tests");
    let support_dir = cfg.support_dir.clone();
    let svc = GatewayService::start(cfg).await.expect("start GatewayService");
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    // Distinct canary secrets embedded across all 3 hops of an imported chain!
    let canary_psk_secret = "CANARY_PSK_SECRET_987";
    let canary_psk_hex = "deadbeef0123456789abcdef9876543210fedcba0123456789abcdef09876543";
    let canary_socks_user = "canary_s5_u";
    let canary_socks_pass = "CANARY_SOCKS_PASS_654";
    let canary_http_user = "canary_http_u";
    let canary_http_pass = "CANARY_HTTP_PASS_321";

    let chain = ChainRouteConfig {
        id: "audit-canary-chain".into(),
        name: "Audit-Canary-Chain".into(),
        hops: vec![
            ChainHopConfig::CmTunnel(CmNodeConfig {
                name: "Hop0-CM-Canary".into(),
                server: "198.51.100.10".into(),
                port: 443,
                sni: "relay.example.com".into(),
                spki_sha256: "a".repeat(64),
                secret_prefix: canary_psk_secret.into(),
                require_webpki: false,
                transport: CmTransport::H2,
                auth: CmAuthConfig::Psk {
                    key_id: canary_psk_secret.into(),
                    psk_hex: canary_psk_hex.into(),
                },
            }),
            ChainHopConfig::Socks5(Socks5NodeConfig {
                name: "Hop1-S5-Canary".into(),
                server: "203.0.113.20".into(),
                port: 1080,
                tls: false,
                sni: None,
                spki_sha256: None,
                username: Some(canary_socks_user.into()),
                password: Some(canary_socks_pass.into()),
                remote_dns: true,
            }),
            ChainHopConfig::HttpProxy(HttpProxyNodeConfig {
                name: "Hop2-HTTP-Canary".into(),
                server: "203.0.113.30".into(),
                port: 8080,
                tls: false,
                sni: None,
                spki_sha256: None,
                username: Some(canary_http_user.into()),
                password: Some(canary_http_pass.into()),
            }),
        ],
        require_encrypted_entry: true,
        expected_exit_country: Some("US".into()),
    };

    // 1. Trigger persistence of ALL 4 managed JSON files:
    //    - managed/cm-profile.json (via chain.import)
    //    - managed/slots.json (via slots.create)
    //    - managed/egress-pin.json (via egress.pin_set)
    //    - managed/ip-hygiene.json (via ip_hygiene.probe_geo_drift)
    let r_chain_import = console
        .rpc(
            "chain.import",
            json!({
                "content": serde_json::to_string(&chain).unwrap(),
                "merge": false
            }),
        )
        .await;
    assert_eq!(
        r_chain_import["ok"],
        json!(true),
        "chain.import canary chain failed: {r_chain_import}"
    );

    let r_hygiene_obs = console
        .rpc(
            "ip_hygiene.probe_geo_drift",
            json!({
                "expected_country": "US",
                "observation": {
                    "ip": "203.0.113.30",
                    "country": "US",
                    "google_observed_country": "US",
                    "is_datacenter": false,
                    "observed_at_unix_ms": 1700000500000u64,
                    "source": "e2e"
                }
            }),
        )
        .await;
    assert_eq!(r_hygiene_obs["ok"], json!(true));

    let r_pin_set = console
        .rpc(
            "egress.pin_set",
            json!({
                "policy": {
                    "exact_ips": ["203.0.113.30"],
                    "allowed_countries": ["US"],
                    "fail_closed": true
                }
            }),
        )
        .await;
    assert_eq!(r_pin_set["ok"], json!(true));

    let r_slot_create = console
        .rpc(
            "slots.create",
            json!({
                "config": {
                    "slot_id": "audit-slot-1",
                    "name": "Audit Secret Slot",
                    "tier": "high_risk_clean",
                    "listen_port": 0,
                    "node_or_chain_id": "Audit-Canary-Chain",
                    "require_proxy_auth": true,
                    "egress_pin": {
                        "exact_ips": ["203.0.113.30"],
                        "allowed_countries": ["US"],
                        "fail_closed": true
                    }
                }
            }),
        )
        .await;
    assert_eq!(
        r_slot_create["ok"],
        json!(true),
        "slots.create failed: {r_slot_create}"
    );

    // Also create a slot with an explicit canary password via SlotManager to verify direct redaction!
    let canary_slot_pass = "CANARY_SLOT_DIRECT_PW_444";
    let direct_tmp = TempDir::new().unwrap();
    let direct_mgr = SlotManager::new(Some(direct_tmp.path())).unwrap();
    let direct_cred = SlotCredential::new("slot_direct_canary", canary_slot_pass.as_bytes()).unwrap();
    assert!(!format!("{direct_cred:?}").contains(canary_slot_pass));
    assert!(!format!("{direct_cred}").contains(canary_slot_pass));
    let direct_sum = direct_mgr
        .create_slot(SlotConfig::new("direct-1", "Direct 1"), Some(direct_cred))
        .unwrap();
    assert!(!serde_json::to_string(&direct_sum)
        .unwrap()
        .contains(canary_slot_pass));
    assert_mode_0600(&direct_tmp.path().join("managed").join("slots.json"));

    // Read the CSPRNG generated password for `audit-slot-1` from `managed/slots.json` as an additional canary.
    let persisted_creds = read_persisted_slot_credentials(&support_dir);
    let (_slot_user, generated_slot_pass) = persisted_creds
        .get("audit-slot-1")
        .expect("audit-slot-1 persisted credential")
        .clone();
    assert!(!generated_slot_pass.is_empty());

    // 2. Collect ALL Console v2 responses and assert ZERO canary secrets appear in ANY of them!
    let r_chain_list = console.rpc("chain.list", json!({})).await;
    let r_slots_list = console.rpc("slots.list", json!({})).await;
    let r_browser_policy = console
        .rpc("slots.browser_policy", json!({ "slot_id": "audit-slot-1" }))
        .await;
    let r_traffic_snap = console.rpc("traffic.snapshot", json!({ "limit": 50 })).await;
    let r_hygiene_list = console.rpc("ip_hygiene.list", json!({})).await;
    let r_shield_status = console.rpc("shield.status", json!({})).await;
    let r_policy_packs = console.rpc("policy_packs.list", json!({})).await;
    let r_egress_pin_get = console.rpc("egress.pin_get", json!({})).await;

    let responses: Vec<(&str, &Value)> = vec![
        ("chain.import", &r_chain_import),
        ("chain.list", &r_chain_list),
        ("slots.create", &r_slot_create),
        ("slots.list", &r_slots_list),
        ("slots.browser_policy", &r_browser_policy),
        ("traffic.snapshot", &r_traffic_snap),
        ("ip_hygiene.list", &r_hygiene_list),
        ("shield.status", &r_shield_status),
        ("policy_packs.list", &r_policy_packs),
        ("egress.pin_get", &r_egress_pin_get),
    ];

    let canaries: Vec<&str> = vec![
        canary_psk_secret,
        canary_psk_hex,
        canary_socks_user,
        canary_socks_pass,
        canary_http_user,
        canary_http_pass,
        generated_slot_pass.as_str(),
    ];

    for (rpc_name, resp) in &responses {
        assert_eq!(resp["ok"], json!(true), "{rpc_name} must succeed: {resp}");
        let serialized = resp.to_string();
        for canary in &canaries {
            assert!(
                !serialized.contains(canary),
                "SECURITY VIOLATION: Console v2 `{rpc_name}` leaked canary secret `{canary}`!"
            );
        }
    }

    // Also confirm `slots.browser_policy` proxy URIs embed zero credentials (`@` absent).
    let http_uri = r_browser_policy["data"]["bundle"]["http_proxy_uri"]
        .as_str()
        .unwrap();
    let socks_uri = r_browser_policy["data"]["bundle"]["socks5_proxy_uri"]
        .as_str()
        .unwrap();
    assert!(!http_uri.contains('@'), "http_proxy_uri must not embed creds: {http_uri}");
    assert!(!socks_uri.contains('@'), "socks5_proxy_uri must not embed creds: {socks_uri}");
    assert_eq!(
        r_browser_policy["data"]["bundle"]["password_configured"],
        json!(true)
    );

    // 3. Verify ALL 4 managed persistence files have exact `0o600` permissions!
    let managed = support_dir.join("managed");
    for filename in [
        "slots.json",
        "ip-hygiene.json",
        "cm-profile.json",
        "egress-pin.json",
    ] {
        assert_mode_0600(&managed.join(filename));
    }

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
}

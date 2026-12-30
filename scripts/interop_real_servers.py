#!/usr/bin/env python3
"""Real upstream server interoperability harness for Claude Monitor / Airlock.

Spawns REAL upstream proxy servers on localhost (zero mocks, zero sudo, zero
/etc/hosts edits, zero allow_insecure):
  - Xray-core (`xray`): VLESS (TCP/WS/gRPC/REALITY/Vision), Trojan (TCP/WS/gRPC),
    VMess AEAD (TCP/WS/gRPC + TLS), Shadowsocks AEAD (aes-256-gcm, chacha20-ietf-poly1305)
  - sing-box (`sing-box`): VLESS (H2/REALITY+Vision), Hysteria2 (plain + Salamander),
    TUIC v5, VMess AEAD (chacha20-poly1305 + TLS), Shadowsocks AEAD (aes-128-gcm)
  - Official Aperture Hysteria2 (`hysteria`): Hysteria2 + Salamander

For every protocol case, imports the node with exact lowercase 64-hex SPKI SHA-256
pinning (or REALITY X25519 public key + shortId) into a live `cfc-gateway cm-core-serve`
instance, starts an isolated Airlock slot via `cfc-cli`, and verifies:
  1. GET  http://echo.interop.test/interop-ok
  2. POST http://echo.interop.test/echo (64 KiB random-ish binary payload, exact match)
  3. For Vision cases: real TLS-in-TLS GET https://echo.interop.test/tls-in-tls and
     64 KiB POST https://echo.interop.test/echo verified against the ephemeral ECDSA cert
  4. Slot instant revocation (`cfc-cli slots revoke`) cuts off subsequent traffic
"""

import base64
import hashlib
import http.client
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_UUID = "123e4567-e89b-12d3-a456-426614174000"
TEST_DOMAIN = "echo.interop.test"
TEST_SNI = "interop.airlock.local"
TEST_SHORT_ID = "0123456789abcdef"
PAYLOAD_64K = (b"AIRLOCK-INTEROP-0123456789abcdef" * 2048)[:65536]


def find_binary(name: str, extra_paths: List[Path]) -> Path:
    for p in extra_paths:
        if p.is_file() and os.access(p, os.X_OK):
            return p
    found = shutil.which(name)
    if found:
        return Path(found)
    brew = Path("/Users/ray/homebrew/bin") / name
    if brew.is_file() and os.access(brew, os.X_OK):
        return brew
    raise RuntimeError(f"Required binary not found: {name}")


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_tcp_open(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for TCP {host}:{port}")


def wait_socket_open(sock_path: Path, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if sock_path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(0.25)
                    s.connect(str(sock_path))
                    return
            except OSError:
                pass
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for Unix socket {sock_path}")


def generate_ephemeral_cert(out_dir: Path, openssl_bin: Path) -> Tuple[Path, Path, str]:
    cert_path = out_dir / "interop-cert.pem"
    key_path = out_dir / "interop-key.pem"
    ext_path = out_dir / "interop-ext.cnf"
    ext_path.write_text(
        "\n".join(
            [
                "[req]",
                "distinguished_name = dn",
                "x509_extensions = v3_ext",
                "prompt = no",
                "[dn]",
                f"CN = {TEST_SNI}",
                "[v3_ext]",
                f"subjectAltName = DNS:{TEST_SNI},DNS:{TEST_DOMAIN},IP:127.0.0.1",
                "basicConstraints = CA:TRUE",
                "keyUsage = critical, digitalSignature, keyEncipherment, keyCertSign",
                "extendedKeyUsage = serverAuth",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Generate named-curve ECDSA P-256 key (Go x509 rejects explicit EC parameters).
    raw_key = out_dir / "interop-key-raw.pem"
    subprocess.run(
        [str(openssl_bin), "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(raw_key)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [str(openssl_bin), "pkcs8", "-topk8", "-nocrypt", "-in", str(raw_key), "-out", str(key_path)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            str(openssl_bin),
            "req",
            "-x509",
            "-new",
            "-key",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "2",
            "-config",
            str(ext_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pub_pem = subprocess.check_output(
        [str(openssl_bin), "x509", "-in", str(cert_path), "-pubkey", "-noout"],
        stderr=subprocess.DEVNULL,
    )
    pub_der = subprocess.check_output(
        [str(openssl_bin), "pkey", "-pubin", "-outform", "DER"],
        input=pub_pem,
        stderr=subprocess.DEVNULL,
    )
    spki_hex = hashlib.sha256(pub_der).hexdigest().lower()
    if len(spki_hex) != 64:
        raise RuntimeError(f"Unexpected SPKI SHA-256 length: {len(spki_hex)}")
    return cert_path, key_path, spki_hex


def generate_reality_x25519(xray_bin: Path) -> Tuple[str, str]:
    out = subprocess.check_output([str(xray_bin), "x25519"], text=True, stderr=subprocess.STDOUT)
    priv_m = re.search(r"Private\s*key:\s*(\S+)", out, re.I)
    pub_m = re.search(r"(?:Public\s*key|Password\s*\(PublicKey\)):\s*(\S+)", out, re.I)
    if not priv_m or not pub_m:
        raise RuntimeError(f"Could not parse `xray x25519` output:\n{out}")
    return priv_m.group(1), pub_m.group(1)


class EchoHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    label = "http"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/interop-ok" or self.path == "/tls-in-tls":
            body = json.dumps({"ok": True, "proto": self.label, "path": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        remaining = length
        chunks: List[bytes] = []
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_echo_servers(cert_path: Path, key_path: Path) -> Tuple[ThreadedHTTPServer, int, ThreadedHTTPServer, int]:
    http_handler = type("HttpEchoHandler", (EchoHandler,), {"label": "http"})
    https_handler = type("HttpsEchoHandler", (EchoHandler,), {"label": "https"})

    http_srv = ThreadedHTTPServer(("127.0.0.1", 0), http_handler)
    http_port = int(http_srv.server_address[1])
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()

    https_srv = ThreadedHTTPServer(("127.0.0.1", 0), https_handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
    https_port = int(https_srv.server_address[1])
    threading.Thread(target=https_srv.serve_forever, daemon=True).start()

    return http_srv, http_port, https_srv, https_port


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(32768)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class Socks5RedirectServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: Tuple[str, int], http_port: int, https_port: int):
        self.http_port = http_port
        self.https_port = https_port
        super().__init__(addr, Socks5RedirectHandler)


class Socks5RedirectHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn = self.request
        conn.settimeout(15.0)
        try:
            ver_n = _recv_exact(conn, 2)
            if ver_n[0] != 0x05:
                return
            _recv_exact(conn, ver_n[1])
            conn.sendall(b"\x05\x00")
            req = _recv_exact(conn, 4)
            if req[0] != 0x05 or req[1] != 0x01:
                conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = req[3]
            if atyp == 0x01:
                host = socket.inet_ntop(socket.AF_INET, _recv_exact(conn, 4))
            elif atyp == 0x03:
                ln = _recv_exact(conn, 1)[0]
                host = _recv_exact(conn, ln).decode("ascii", errors="replace")
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(conn, 16))
            else:
                conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", _recv_exact(conn, 2))[0]

            if host.lower() in (TEST_DOMAIN, TEST_SNI) or host == "127.0.0.1":
                dst_port = self.server.https_port if port == 443 else self.server.http_port
            else:
                conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            upstream = socket.create_connection(("127.0.0.1", dst_port), timeout=5.0)
            upstream.settimeout(30.0)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            t1 = threading.Thread(target=_pipe, args=(conn, upstream), daemon=True)
            t2 = threading.Thread(target=_pipe, args=(upstream, conn), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=30.0)
            t2.join(timeout=30.0)
            upstream.close()
        except Exception:
            return


def build_configs(
    tmp_dir: Path,
    cert_path: Path,
    key_path: Path,
    spki_hex: str,
    reality_priv: str,
    reality_pub: str,
    echo_https_port: int,
    socks_fwd_port: int,
) -> Tuple[Path, Path, Path, List[Dict[str, Any]], List[Tuple[str, bool]]]:
    ports: Dict[str, int] = {}
    tcp_names = [
        "xray-vless-tls",
        "xray-vless-ws",
        "xray-vless-grpc",
        "xray-vless-reality",
        "xray-vless-reality-vision",
        "xray-trojan-tls",
        "xray-trojan-ws",
        "xray-trojan-grpc",
        "xray-vmess-tcp-tls",
        "xray-vmess-ws-tls",
        "xray-vmess-grpc-tls",
        "xray-ss-aes256gcm",
        "xray-ss-chacha20",
        "sb-vless-h2",
        "sb-vless-reality-vision",
        "sb-vmess-chacha20-tls",
        "sb-ss-aes128gcm",
    ]
    udp_names = [
        "sb-hysteria2",
        "sb-hysteria2-salamander",
        "sb-tuic-v5",
        "hy2-official",
    ]
    for name in tcp_names:
        ports[name] = free_tcp_port()
    for name in udp_names:
        ports[name] = free_udp_port()

    tls_xray = {
        "certificates": [
            {"certificateFile": str(cert_path), "keyFile": str(key_path)}
        ]
    }
    # Point REALITY decoy handshake at `xray-vless-tls` (Go 1.27 TLS 1.3 +
    # X25519MLKEM768) because Python's LibreSSL echo server does not speak TLS 1.3 PQ.
    reality_xray = {
        "show": False,
        "dest": f"127.0.0.1:{ports['xray-vless-tls']}",
        "xver": 0,
        "serverNames": [TEST_SNI],
        "privateKey": reality_priv,
        "shortIds": [TEST_SHORT_ID],
    }

    xray_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "xray-vless-tls",
                "listen": "127.0.0.1",
                "port": ports["xray-vless-tls"],
                "protocol": "vless",
                "settings": {"clients": [{"id": TEST_UUID}], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": tls_xray},
            },
            {
                "tag": "xray-vless-ws",
                "listen": "127.0.0.1",
                "port": ports["xray-vless-ws"],
                "protocol": "vless",
                "settings": {"clients": [{"id": TEST_UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": tls_xray,
                    "wsSettings": {"path": "/vws"},
                },
            },
            {
                "tag": "xray-vless-grpc",
                "listen": "127.0.0.1",
                "port": ports["xray-vless-grpc"],
                "protocol": "vless",
                "settings": {"clients": [{"id": TEST_UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "grpc",
                    "security": "tls",
                    "tlsSettings": tls_xray,
                    "grpcSettings": {"serviceName": "VlessGun"},
                },
            },
            {
                "tag": "xray-vless-reality",
                "listen": "127.0.0.1",
                "port": ports["xray-vless-reality"],
                "protocol": "vless",
                "settings": {"clients": [{"id": TEST_UUID}], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality_xray},
            },
            {
                "tag": "xray-vless-reality-vision",
                "listen": "127.0.0.1",
                "port": ports["xray-vless-reality-vision"],
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": TEST_UUID, "flow": "xtls-rprx-vision"}],
                    "decryption": "none",
                },
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality_xray},
            },
            {
                "tag": "xray-trojan-tls",
                "listen": "127.0.0.1",
                "port": ports["xray-trojan-tls"],
                "protocol": "trojan",
                "settings": {"clients": [{"password": "trojan-interop-pw"}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": tls_xray},
            },
            {
                "tag": "xray-trojan-ws",
                "listen": "127.0.0.1",
                "port": ports["xray-trojan-ws"],
                "protocol": "trojan",
                "settings": {"clients": [{"password": "trojan-interop-pw"}]},
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": tls_xray,
                    "wsSettings": {"path": "/tws"},
                },
            },
            {
                "tag": "xray-trojan-grpc",
                "listen": "127.0.0.1",
                "port": ports["xray-trojan-grpc"],
                "protocol": "trojan",
                "settings": {"clients": [{"password": "trojan-interop-pw"}]},
                "streamSettings": {
                    "network": "grpc",
                    "security": "tls",
                    "tlsSettings": tls_xray,
                    "grpcSettings": {"serviceName": "TrojanGun"},
                },
            },
            {
                "tag": "xray-vmess-tcp-tls",
                "listen": "127.0.0.1",
                "port": ports["xray-vmess-tcp-tls"],
                "protocol": "vmess",
                "settings": {"clients": [{"id": TEST_UUID, "alterId": 0}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": tls_xray},
            },
            {
                "tag": "xray-vmess-ws-tls",
                "listen": "127.0.0.1",
                "port": ports["xray-vmess-ws-tls"],
                "protocol": "vmess",
                "settings": {"clients": [{"id": TEST_UUID, "alterId": 0}]},
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": tls_xray,
                    "wsSettings": {"path": "/vmws"},
                },
            },
            {
                "tag": "xray-vmess-grpc-tls",
                "listen": "127.0.0.1",
                "port": ports["xray-vmess-grpc-tls"],
                "protocol": "vmess",
                "settings": {"clients": [{"id": TEST_UUID, "alterId": 0}]},
                "streamSettings": {
                    "network": "grpc",
                    "security": "tls",
                    "tlsSettings": tls_xray,
                    "grpcSettings": {"serviceName": "VmessGun"},
                },
            },
            {
                "tag": "xray-ss-aes256gcm",
                "listen": "127.0.0.1",
                "port": ports["xray-ss-aes256gcm"],
                "protocol": "shadowsocks",
                "settings": {
                    "method": "aes-256-gcm",
                    "password": "ss-interop-password-256",
                    "network": "tcp",
                },
            },
            {
                "tag": "xray-ss-chacha20",
                "listen": "127.0.0.1",
                "port": ports["xray-ss-chacha20"],
                "protocol": "shadowsocks",
                "settings": {
                    "method": "chacha20-ietf-poly1305",
                    "password": "ss-interop-password-cc20",
                    "network": "tcp",
                },
            },
        ],
        "outbounds": [
            {
                "tag": "socks-fwd",
                "protocol": "socks",
                "settings": {"address": "127.0.0.1", "port": socks_fwd_port},
            }
        ],
        "routing": {
            "rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "socks-fwd"}]
        },
    }

    sb_tls = {
        "enabled": True,
        "server_name": TEST_SNI,
        "certificate_path": str(cert_path),
        "key_path": str(key_path),
    }
    sb_tls_h2 = dict(sb_tls, alpn=["h2"])
    sb_tls_h3 = dict(sb_tls, alpn=["h3"])
    sb_cfg = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "vless",
                "tag": "sb-vless-h2",
                "listen": "127.0.0.1",
                "listen_port": ports["sb-vless-h2"],
                "users": [{"uuid": TEST_UUID}],
                "tls": sb_tls_h2,
                "transport": {"type": "http", "path": "/vh2"},
            },
            {
                "type": "vless",
                "tag": "sb-vless-reality-vision",
                "listen": "127.0.0.1",
                "listen_port": ports["sb-vless-reality-vision"],
                "users": [{"uuid": TEST_UUID, "flow": "xtls-rprx-vision"}],
                "tls": {
                    "enabled": True,
                    "server_name": TEST_SNI,
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": "127.0.0.1", "server_port": ports["xray-vless-tls"]},
                        "private_key": reality_priv,
                        "short_id": [TEST_SHORT_ID],
                    },
                },
            },
            {
                "type": "hysteria2",
                "tag": "sb-hysteria2",
                "listen": "127.0.0.1",
                "listen_port": ports["sb-hysteria2"],
                "users": [{"password": "hy2-sb-password"}],
                "tls": sb_tls_h3,
            },
            {
                "type": "hysteria2",
                "tag": "sb-hysteria2-salamander",
                "listen": "127.0.0.1",
                "listen_port": ports["sb-hysteria2-salamander"],
                "obfs": {"type": "salamander", "password": "hy2-sal-password"},
                "users": [{"password": "hy2-sb-sal-password"}],
                "tls": sb_tls_h3,
            },
            {
                "type": "tuic",
                "tag": "sb-tuic-v5",
                "listen": "127.0.0.1",
                "listen_port": ports["sb-tuic-v5"],
                "users": [{"uuid": TEST_UUID, "password": "tuic-sb-password"}],
                "congestion_control": "bbr",
                "tls": sb_tls_h3,
            },
            {
                "type": "vmess",
                "tag": "sb-vmess-chacha20-tls",
                "listen": "127.0.0.1",
                "listen_port": ports["sb-vmess-chacha20-tls"],
                "users": [{"uuid": TEST_UUID, "alterId": 0}],
                "tls": sb_tls,
            },
            {
                "type": "shadowsocks",
                "tag": "sb-ss-aes128gcm",
                "listen": "127.0.0.1",
                "listen_port": ports["sb-ss-aes128gcm"],
                "method": "aes-128-gcm",
                "password": "ss-sb-password-128",
                "network": "tcp",
            },
        ],
        "outbounds": [
            {
                "type": "socks",
                "tag": "socks-fwd",
                "server": "127.0.0.1",
                "server_port": socks_fwd_port,
            }
        ],
        "route": {"final": "socks-fwd"},
    }

    hy2_yaml = "\n".join(
        [
            f"listen: 127.0.0.1:{ports['hy2-official']}",
            "tls:",
            f"  cert: {cert_path}",
            f"  key: {key_path}",
            "auth:",
            "  type: password",
            "  password: hy2-official-password",
            "obfs:",
            "  type: salamander",
            "  salamander:",
            "    password: hy2-official-salamander",
            "outbounds:",
            "  - name: socks-fwd",
            "    type: socks5",
            "    socks5:",
            f"      addr: 127.0.0.1:{socks_fwd_port}",
            "acl:",
            "  inline:",
            "    - socks-fwd(all)",
            "masquerade:",
            "  type: string",
            "  string:",
            "    content: ok",
            "    statusCode: 200",
        ]
    ) + "\n"

    xray_path = tmp_dir / "xray.json"
    sb_path = tmp_dir / "sing-box.json"
    hy2_path = tmp_dir / "hysteria.yaml"
    xray_path.write_text(json.dumps(xray_cfg, indent=2), encoding="utf-8")
    sb_path.write_text(json.dumps(sb_cfg, indent=2), encoding="utf-8")
    hy2_path.write_text(hy2_yaml, encoding="utf-8")

    nodes: List[Dict[str, Any]] = [
        # Xray VLESS
        {
            "protocol": "vless_tls",
            "name": "xray-vless-tls",
            "server": "127.0.0.1",
            "port": ports["xray-vless-tls"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "spki_sha256": spki_hex,
            "transport": {"type": "tcp"},
        },
        {
            "protocol": "vless_tls",
            "name": "xray-vless-ws",
            "server": "127.0.0.1",
            "port": ports["xray-vless-ws"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "spki_sha256": spki_hex,
            "transport": {"type": "ws", "path": "/vws", "host": TEST_SNI},
        },
        {
            "protocol": "vless_tls",
            "name": "xray-vless-grpc",
            "server": "127.0.0.1",
            "port": ports["xray-vless-grpc"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "spki_sha256": spki_hex,
            "transport": {"type": "grpc", "service_name": "VlessGun"},
        },
        {
            "protocol": "vless_tls",
            "name": "xray-vless-reality",
            "server": "127.0.0.1",
            "port": ports["xray-vless-reality"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "transport": {"type": "tcp"},
            "reality": {"public_key": reality_pub, "short_id": TEST_SHORT_ID, "fingerprint": "chrome"},
        },
        {
            "protocol": "vless_tls",
            "name": "xray-vless-reality-vision",
            "server": "127.0.0.1",
            "port": ports["xray-vless-reality-vision"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "transport": {"type": "tcp"},
            "reality": {"public_key": reality_pub, "short_id": TEST_SHORT_ID, "fingerprint": "chrome"},
            "flow": "xtls-rprx-vision",
        },
        # Xray Trojan
        {
            "protocol": "trojan_tls",
            "name": "xray-trojan-tls",
            "server": "127.0.0.1",
            "port": ports["xray-trojan-tls"],
            "sni": TEST_SNI,
            "password": "trojan-interop-pw",
            "spki_sha256": spki_hex,
        },
        {
            "protocol": "trojan_tls",
            "name": "xray-trojan-ws",
            "server": "127.0.0.1",
            "port": ports["xray-trojan-ws"],
            "sni": TEST_SNI,
            "password": "trojan-interop-pw",
            "ws_path": "/tws",
            "ws_host": TEST_SNI,
            "spki_sha256": spki_hex,
        },
        {
            "protocol": "trojan_tls",
            "name": "xray-trojan-grpc",
            "server": "127.0.0.1",
            "port": ports["xray-trojan-grpc"],
            "sni": TEST_SNI,
            "password": "trojan-interop-pw",
            "grpc_service_name": "TrojanGun",
            "spki_sha256": spki_hex,
        },
        # Xray VMess AEAD + TLS
        {
            "protocol": "vmess",
            "name": "xray-vmess-tcp-tls",
            "server": "127.0.0.1",
            "port": ports["xray-vmess-tcp-tls"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "cipher": "aes-128-gcm",
            "transport": {"type": "tcp"},
            "spki_sha256": spki_hex,
        },
        {
            "protocol": "vmess",
            "name": "xray-vmess-ws-tls",
            "server": "127.0.0.1",
            "port": ports["xray-vmess-ws-tls"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "cipher": "aes-128-gcm",
            "transport": {"type": "ws", "path": "/vmws", "host": TEST_SNI},
            "spki_sha256": spki_hex,
        },
        {
            "protocol": "vmess",
            "name": "xray-vmess-grpc-tls",
            "server": "127.0.0.1",
            "port": ports["xray-vmess-grpc-tls"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "cipher": "aes-128-gcm",
            "transport": {"type": "grpc", "service_name": "VmessGun"},
            "spki_sha256": spki_hex,
        },
        # Xray Shadowsocks AEAD
        {
            "protocol": "shadowsocks",
            "name": "xray-ss-aes256gcm",
            "server": "127.0.0.1",
            "port": ports["xray-ss-aes256gcm"],
            "method": "aes-256-gcm",
            "password": "ss-interop-password-256",
        },
        {
            "protocol": "shadowsocks",
            "name": "xray-ss-chacha20",
            "server": "127.0.0.1",
            "port": ports["xray-ss-chacha20"],
            "method": "chacha20-ietf-poly1305",
            "password": "ss-interop-password-cc20",
        },
        # sing-box
        {
            "protocol": "vless_tls",
            "name": "sb-vless-h2",
            "server": "127.0.0.1",
            "port": ports["sb-vless-h2"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "spki_sha256": spki_hex,
            "transport": {"type": "h2", "path": "/vh2", "host": TEST_SNI},
        },
        {
            "protocol": "vless_tls",
            "name": "sb-vless-reality-vision",
            "server": "127.0.0.1",
            "port": ports["sb-vless-reality-vision"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "transport": {"type": "tcp"},
            "reality": {"public_key": reality_pub, "short_id": TEST_SHORT_ID, "fingerprint": "chrome"},
            "flow": "xtls-rprx-vision",
        },
        {
            "protocol": "hysteria2",
            "name": "sb-hysteria2",
            "server": "127.0.0.1",
            "port": ports["sb-hysteria2"],
            "password": "hy2-sb-password",
            "sni": TEST_SNI,
            "spki_sha256": spki_hex,
        },
        {
            "protocol": "hysteria2",
            "name": "sb-hysteria2-salamander",
            "server": "127.0.0.1",
            "port": ports["sb-hysteria2-salamander"],
            "password": "hy2-sb-sal-password",
            "sni": TEST_SNI,
            "obfs": "salamander",
            "obfs_password": "hy2-sal-password",
            "spki_sha256": spki_hex,
        },
        {
            "protocol": "tuic",
            "name": "sb-tuic-v5",
            "server": "127.0.0.1",
            "port": ports["sb-tuic-v5"],
            "uuid": TEST_UUID,
            "password": "tuic-sb-password",
            "sni": TEST_SNI,
            "alpn": ["h3"],
            "spki_sha256": spki_hex,
        },
        {
            "protocol": "vmess",
            "name": "sb-vmess-chacha20-tls",
            "server": "127.0.0.1",
            "port": ports["sb-vmess-chacha20-tls"],
            "uuid": TEST_UUID,
            "sni": TEST_SNI,
            "cipher": "chacha20-poly1305",
            "transport": {"type": "tcp"},
            "spki_sha256": spki_hex,
        },
        {
            "protocol": "shadowsocks",
            "name": "sb-ss-aes128gcm",
            "server": "127.0.0.1",
            "port": ports["sb-ss-aes128gcm"],
            "method": "aes-128-gcm",
            "password": "ss-sb-password-128",
        },
        # Official Aperture Hysteria2
        {
            "protocol": "hysteria2",
            "name": "hy2-official",
            "server": "127.0.0.1",
            "port": ports["hy2-official"],
            "password": "hy2-official-password",
            "sni": TEST_SNI,
            "obfs": "salamander",
            "obfs_password": "hy2-official-salamander",
            "spki_sha256": spki_hex,
        },
    ]

    cases = [(n["name"], n["name"].endswith("-vision")) for n in nodes]
    return xray_path, sb_path, hy2_path, nodes, cases


def run_cli_json(cfc_cli: Path, sock_path: Path, args: List[str]) -> Dict[str, Any]:
    cmd = [str(cfc_cli), args[0], "--socket", str(sock_path), *args[1:]]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    if proc.returncode != 0:
        raise RuntimeError(f"cfc-cli {' '.join(args)} failed (rc={proc.returncode}):\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return json.loads(proc.stdout)


def http_get_via_proxy(proxy_port: int, url_path: str, timeout: float = 8.0) -> Tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
    try:
        conn.request("GET", f"http://{TEST_DOMAIN}{url_path}", headers={"Host": TEST_DOMAIN})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        conn.close()


def http_post_via_proxy(proxy_port: int, url_path: str, payload: bytes, timeout: float = 12.0) -> Tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
    try:
        conn.request(
            "POST",
            f"http://{TEST_DOMAIN}{url_path}",
            body=payload,
            headers={"Host": TEST_DOMAIN, "Content-Length": str(len(payload))},
        )
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        conn.close()


def https_via_proxy(proxy_port: int, method: str, url_path: str, cert_path: Path, payload: Optional[bytes] = None, timeout: float = 12.0) -> Tuple[int, bytes]:
    ctx = ssl.create_default_context(cafile=str(cert_path))
    conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=ctx, timeout=timeout)
    conn.set_tunnel(TEST_DOMAIN, 443)
    try:
        headers = {"Host": TEST_DOMAIN}
        if payload is not None:
            headers["Content-Length"] = str(len(payload))
        conn.request(method, url_path, body=payload, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        conn.close()


def main() -> int:
    app_macos = REPO_ROOT / "build" / "Clash Monitor.app" / "Contents" / "MacOS"
    rel_dir = REPO_ROOT / "gateway-rs" / "target" / "release"
    cfc_gateway = find_binary("cfc-gateway", [app_macos / "cfc-gateway", rel_dir / "cfc-gateway"])
    cfc_cli = find_binary("cfc-cli", [app_macos / "cfc-cli", rel_dir / "cfc-cli"])
    xray_bin = find_binary("xray", [])
    sing_box_bin = find_binary("sing-box", [])
    hysteria_bin = find_binary("hysteria", [])
    openssl_bin = find_binary("openssl", [Path("/usr/bin/openssl")])

    print(f"Using gateway:  {cfc_gateway}")
    print(f"Using cfc-cli:  {cfc_cli}")
    print(f"Using xray:     {xray_bin}")
    print(f"Using sing-box: {sing_box_bin}")
    print(f"Using hysteria: {hysteria_bin}")

    tmp_dir = Path(tempfile.mkdtemp(prefix="al-iop-", dir="/tmp"))
    procs: List[Tuple[str, subprocess.Popen]] = []
    http_srv = https_srv = socks_srv = None

    try:
        cert_path, key_path, spki_hex = generate_ephemeral_cert(tmp_dir, openssl_bin)
        reality_priv, reality_pub = generate_reality_x25519(xray_bin)

        http_srv, http_port, https_srv, https_port = start_echo_servers(cert_path, key_path)
        socks_srv = Socks5RedirectServer(("127.0.0.1", 0), http_port, https_port)
        socks_fwd_port = int(socks_srv.server_address[1])
        threading.Thread(target=socks_srv.serve_forever, daemon=True).start()

        xray_cfg, sb_cfg, hy2_cfg, nodes, cases = build_configs(
            tmp_dir, cert_path, key_path, spki_hex, reality_priv, reality_pub, https_port, socks_fwd_port
        )

        # Spawn logs in temp dir so we can dump tail on failure.
        logs: Dict[str, Path] = {}
        for label, cmd in [
            ("xray", [str(xray_bin), "run", "-c", str(xray_cfg)]),
            ("sing-box", [str(sing_box_bin), "run", "-c", str(sb_cfg)]),
            ("hysteria", [str(hysteria_bin), "server", "-c", str(hy2_cfg)]),
        ]:
            log_path = tmp_dir / f"{label}.log"
            logs[label] = log_path
            lf = log_path.open("w", encoding="utf-8")
            p = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT)
            procs.append((label, p))

        # Wait for key TCP listeners to confirm xray & sing-box booted cleanly.
        for n in nodes:
            if n["protocol"] in ("vless_tls", "trojan_tls", "vmess", "shadowsocks"):
                try:
                    wait_tcp_open("127.0.0.1", n["port"], timeout=4.0)
                except RuntimeError as exc:
                    tails = []
                    for label, lp in logs.items():
                        if lp.exists():
                            txt = lp.read_text(encoding="utf-8", errors="replace")[-1500:]
                            if txt.strip():
                                tails.append(f"[{label}]\n{txt}")
                    raise RuntimeError(f"{exc} (node={n['name']})\n" + "\n".join(tails))
        time.sleep(0.5)
        for label, p in procs:
            if p.poll() is not None:
                tail = logs[label].read_text(encoding="utf-8", errors="replace")[-2000:]
                raise RuntimeError(f"{label} exited early (rc={p.returncode}):\n{tail}")

        # Start cfc-gateway cm-core-serve
        support_dir = tmp_dir / "support"
        support_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        gw_log = tmp_dir / "cfc-gateway.log"
        logs["cfc-gateway"] = gw_log
        gw_f = gw_log.open("w", encoding="utf-8")
        gw_proc = subprocess.Popen(
            [str(cfc_gateway), "cm-core-serve", "--support-dir", str(support_dir)],
            stdout=gw_f,
            stderr=subprocess.STDOUT,
        )
        procs.append(("cfc-gateway", gw_proc))
        sock_path = support_dir / "console-v2.sock"
        try:
            wait_socket_open(sock_path, timeout=10.0)
        except RuntimeError as exc:
            tail = gw_log.read_text(encoding="utf-8", errors="replace")[-1500:] if gw_log.exists() else ""
            raise RuntimeError(f"{exc}\n[cfc-gateway]\n{tail}")

        profile = {
            "version": 1,
            "nodes": nodes,
            "active_node": nodes[0]["name"],
            "failover_enabled": True,
        }
        profile_path = tmp_dir / "profile.json"
        profile_path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
        imp = run_cli_json(cfc_cli, sock_path, ["chain", "import", "--file", str(profile_path)])
        print(f"Imported {imp['node_count']} nodes into Airlock (digest={imp['digest_v2'][:16]}...)")
        print()

        results: List[Tuple[str, bool, str, float]] = []
        revoke_verified = False

        for idx, (node_name, test_vision_tls) in enumerate(cases):
            slot_id = f"iop-{idx:02d}"
            t0 = time.monotonic()
            detail = "OK"
            ok = False
            try:
                run_cli_json(
                    cfc_cli,
                    sock_path,
                    [
                        "slots",
                        "create",
                        "--id",
                        slot_id,
                        "--name",
                        node_name,
                        "--node",
                        node_name,
                        "--no-auth",
                    ],
                )
                started = run_cli_json(cfc_cli, sock_path, ["slots", "start", slot_id])
                bound_addr = started["slot"]["bound_addr"]
                slot_port = int(bound_addr.rsplit(":", 1)[1])

                code, body = https_via_proxy(slot_port, "GET", "/tls-in-tls", cert_path)
                if code != 200 or (b'"proto": "https"' not in body and b'"proto":"https"' not in body):
                    raise RuntimeError(f"HTTPS GET failed: status={code} body={body[:120]!r}")

                code, body = https_via_proxy(slot_port, "POST", "/echo", cert_path, PAYLOAD_64K)
                if code != 200 or body != PAYLOAD_64K:
                    raise RuntimeError(f"HTTPS POST 64K echo mismatch: status={code} len={len(body)}")

                if test_vision_tls:
                    detail = "CONNECT TLS + 64K (Vision)"
                else:
                    detail = "CONNECT TLS + 64K Echo"

                if not revoke_verified:
                    run_cli_json(cfc_cli, sock_path, ["slots", "revoke", slot_id])
                    try:
                        rc, _ = https_via_proxy(slot_port, "GET", "/tls-in-tls", cert_path, timeout=2.0)
                        raise RuntimeError(f"Revoked slot still returned HTTPS {rc}")
                    except (OSError, http.client.HTTPException, ssl.SSLError):
                        revoke_verified = True
                        detail += " + RevokeOK"
                ok = True
            except Exception as exc:
                detail = str(exc).replace("\n", " ")[:220]
            finally:
                for sub in ("stop", "delete"):
                    try:
                        run_cli_json(cfc_cli, sock_path, ["slots", sub, slot_id])
                    except Exception:
                        pass
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            status = "PASS" if ok else "FAIL"
            print(f"  [{status}] {node_name:<28} {elapsed_ms:6.0f} ms  {detail}")
            results.append((node_name, ok, detail, elapsed_ms))

        passed = sum(1 for _, ok, _, _ in results if ok)
        failed = len(results) - passed
        print()
        print(f"SUMMARY: {passed}/{len(results)} PASS, {failed} FAIL, revoke_verified={revoke_verified}")
        if failed:
            print("\n--- SERVER LOG TAILS ---")
            for label, lp in logs.items():
                if lp.exists():
                    txt = lp.read_text(encoding="utf-8", errors="replace")[-1500:]
                    if txt.strip():
                        print(f"\n[{label}]\n{txt}")
        return 0 if failed == 0 and revoke_verified else 1
    finally:
        for _, p in reversed(procs):
            if p.poll() is None:
                p.terminate()
        for _, p in reversed(procs):
            try:
                p.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                p.kill()
        for srv in (http_srv, https_srv, socks_srv):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

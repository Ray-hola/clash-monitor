#!/usr/bin/env bash
# Auditable Linux VPS bootstrap installer for Claude Monitor `cm-server` (CM-Tunnel v1).
# Usage:
#   sudo bash deploy/cm-server/install-vps.sh --domain tunnel.example.com \
#     [--server-addr 203.0.113.10] [--node-id tokyo-01] [--egress-ip 203.0.113.10] \
#     [--egress-country JP] [--auth mtls|psk] [--listen 0.0.0.0:443] [--port 443] \
#     [--decoy-dir /var/www/decoy] [--force-reinit]
set -euo pipefail

DOMAIN=""
SERVER_ADDR=""
NODE_ID=""
EGRESS_IP=""
EGRESS_COUNTRY=""
AUTH="mtls"
LISTEN="0.0.0.0:443"
PORT="443"
DECOY_DIR=""
FORCE_REINIT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)
      [[ $# -ge 2 ]] || { echo "ERROR: --domain requires a value." >&2; exit 2; }
      DOMAIN="$2"; shift 2 ;;
    --server-addr)
      [[ $# -ge 2 ]] || { echo "ERROR: --server-addr requires a value." >&2; exit 2; }
      SERVER_ADDR="$2"; shift 2 ;;
    --node-id)
      [[ $# -ge 2 ]] || { echo "ERROR: --node-id requires a value." >&2; exit 2; }
      NODE_ID="$2"; shift 2 ;;
    --egress-ip)
      [[ $# -ge 2 ]] || { echo "ERROR: --egress-ip requires a value." >&2; exit 2; }
      EGRESS_IP="$2"; shift 2 ;;
    --egress-country)
      [[ $# -ge 2 ]] || { echo "ERROR: --egress-country requires a value." >&2; exit 2; }
      EGRESS_COUNTRY="$2"; shift 2 ;;
    --auth)
      [[ $# -ge 2 ]] || { echo "ERROR: --auth requires a value." >&2; exit 2; }
      AUTH="$2"; shift 2 ;;
    --listen)
      [[ $# -ge 2 ]] || { echo "ERROR: --listen requires a value." >&2; exit 2; }
      LISTEN="$2"; shift 2 ;;
    --port)
      [[ $# -ge 2 ]] || { echo "ERROR: --port requires a value." >&2; exit 2; }
      PORT="$2"; shift 2 ;;
    --decoy-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --decoy-dir requires a value." >&2; exit 2; }
      DECOY_DIR="$2"; shift 2 ;;
    --force-reinit)
      FORCE_REINIT=1; shift ;;
    -h|--help)
      echo "Usage: sudo bash deploy/cm-server/install-vps.sh --domain <host> [--server-addr <ip_or_host>] [--node-id <name>] [--egress-ip <ip>] [--egress-country <CC>] [--auth mtls|psk] [--listen 0.0.0.0:443] [--port 443] [--decoy-dir <dir>] [--force-reinit]"
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$DOMAIN" ]]; then
  echo "ERROR: --domain <host> is required." >&2
  exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo)." >&2
  exit 1
fi

CONFIG_FILE="/etc/cm-server/server-config.json"
if [[ -e "$CONFIG_FILE" || -L "$CONFIG_FILE" ]]; then
  if [[ "$FORCE_REINIT" -ne 1 ]]; then
    echo "ERROR: $CONFIG_FILE already exists. Refusing to overwrite existing server keys and client allowlist." >&2
    echo "       Pass --force-reinit only if you intentionally want to regenerate all credentials." >&2
    exit 1
  fi
fi

# Locate cargo across $SUDO_USER's $HOME/.cargo/bin, $PATH, and /root/.cargo/bin.
CARGO_BIN=""
BUILD_AS_USER=""
SUDO_HOME=""
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  if command -v getent >/dev/null 2>&1; then
    SUDO_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
  fi
  if [[ -z "$SUDO_HOME" && -d "/home/$SUDO_USER" ]]; then
    SUDO_HOME="/home/$SUDO_USER"
  fi
fi

if [[ -n "$SUDO_HOME" && -x "$SUDO_HOME/.cargo/bin/cargo" ]]; then
  CARGO_BIN="$SUDO_HOME/.cargo/bin/cargo"
  BUILD_AS_USER="$SUDO_USER"
elif command -v cargo >/dev/null 2>&1; then
  CARGO_BIN="$(command -v cargo)"
  if [[ "$CARGO_BIN" != /root/* && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    BUILD_AS_USER="$SUDO_USER"
  fi
elif [[ -x "/root/.cargo/bin/cargo" ]]; then
  CARGO_BIN="/root/.cargo/bin/cargo"
else
  echo "ERROR: cargo not found in PATH, \$SUDO_USER/.cargo/bin, or /root/.cargo/bin." >&2
  echo "       Install Rust (rustup) before running this installer." >&2
  exit 1
fi

CARGO_DIR="$(dirname "$CARGO_BIN")"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

echo "[1/4] Building cm-server release binary (cargo: $CARGO_BIN)..."
if [[ -n "$BUILD_AS_USER" ]]; then
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$BUILD_AS_USER" -- env "PATH=$CARGO_DIR:$PATH" \
      "$CARGO_BIN" build --release --locked --manifest-path "$REPO_ROOT/server-rs/Cargo.toml"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u "$BUILD_AS_USER" -- env "PATH=$CARGO_DIR:$PATH" \
      "$CARGO_BIN" build --release --locked --manifest-path "$REPO_ROOT/server-rs/Cargo.toml"
  else
    PATH="$CARGO_DIR:$PATH" "$CARGO_BIN" build --release --locked --manifest-path "$REPO_ROOT/server-rs/Cargo.toml"
  fi
else
  PATH="$CARGO_DIR:$PATH" "$CARGO_BIN" build --release --locked --manifest-path "$REPO_ROOT/server-rs/Cargo.toml"
fi
install -m 0755 "$REPO_ROOT/server-rs/target/release/cm-server" /usr/local/bin/cm-server

echo "[2/4] Initializing /etc/cm-server (0700)..."
mkdir -p -m 0700 /etc/cm-server
chmod 0700 /etc/cm-server

INIT_ARGS=(
  init
  --domain "$DOMAIN"
  --listen "$LISTEN"
  --port "$PORT"
  --auth "$AUTH"
  --out-dir /etc/cm-server
)
[[ -n "$SERVER_ADDR" ]] && INIT_ARGS+=(--server-addr "$SERVER_ADDR")
[[ -n "$NODE_ID" ]] && INIT_ARGS+=(--node-id "$NODE_ID")
[[ -n "$EGRESS_IP" ]] && INIT_ARGS+=(--egress-ip "$EGRESS_IP")
[[ -n "$EGRESS_COUNTRY" ]] && INIT_ARGS+=(--egress-country "$EGRESS_COUNTRY")
[[ -n "$DECOY_DIR" ]] && INIT_ARGS+=(--decoy-dir "$DECOY_DIR")
[[ "$FORCE_REINIT" -eq 1 ]] && INIT_ARGS+=(--force)

/usr/local/bin/cm-server "${INIT_ARGS[@]}"

echo "[3/4] Running cm-server doctor..."
/usr/local/bin/cm-server doctor --config /etc/cm-server/server-config.json

echo "[4/4] Installing and starting hardened systemd unit..."
install -m 0644 /etc/cm-server/cm-server.service /etc/systemd/system/cm-server.service
systemctl daemon-reload
systemctl enable --now cm-server
systemctl status cm-server --no-pager

echo ""
echo "DONE! Copy /etc/cm-server/client-profile.json (or client-uri.txt) securely to your Mac"
echo "and import it inside Claude Monitor -> 代理 -> 导入自研内核节点 (cm:// / JSON)."

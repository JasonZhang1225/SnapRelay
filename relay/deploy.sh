#!/usr/bin/env bash
set -euo pipefail

# Generic open-source installer for snaprelay-relay on Linux (systemd).
# Contains no personal hosts, credentials, or keys.
#
# Usage:
#   sudo ./deploy.sh [OPTIONS]
#
# Options:
#   --listen ADDR          Bind address (default: 127.0.0.1:18770)
#   --auth-file PATH       Path to existing secret file (0600/0640, min 16 chars)
#   --self-signed          Generate a persistent self-signed TLS cert (no domain needed)
#   --san HOSTS            Comma-separated IP/DNS SANs for --self-signed (all entries included)
#   --max-bytes BYTES      Max encrypted image payload size (default: 33554432)
#   --max-global-bytes B   Max global in-memory buffer budget (default: 100663296)
#   --max-rooms N          Max concurrent rooms (default: 64)
#   --trusted-proxies LIST Comma-separated trusted reverse-proxy IPs/CIDRs (e.g. 127.0.0.1,::1)
#   --binary PATH          Use a prebuilt snaprelay-relay binary instead of compiling

LISTEN="127.0.0.1:18770"
AUTH_FILE_SRC=""
SELF_SIGNED=0
SAN=""
MAX_BYTES="33554432"
MAX_GLOBAL_BYTES="100663296"
MAX_ROOMS="64"
TRUSTED_PROXIES=""
BINARY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --listen) LISTEN="$2"; shift 2 ;;
    --auth-file) AUTH_FILE_SRC="$2"; shift 2 ;;
    --self-signed) SELF_SIGNED=1; shift ;;
    --san) SAN="$2"; shift 2 ;;
    --max-bytes) MAX_BYTES="$2"; shift 2 ;;
    --max-global-bytes) MAX_GLOBAL_BYTES="$2"; shift 2 ;;
    --max-rooms) MAX_ROOMS="$2"; shift 2 ;;
    --trusted-proxies) TRUSTED_PROXIES="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    -h|--help) sed -n '3,20p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo ./deploy.sh ...)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DEST="/usr/local/bin/snaprelay-relay"
ETC_DIR="/etc/snaprelay-relay"
ENV_FILE="$ETC_DIR/relay.env"
AUTH_FILE="$ETC_DIR/auth.secret"
SERVICE_DEST="/etc/systemd/system/snaprelay-relay.service"

if ! id -u snaprelay >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin snaprelay
fi

if [[ -n "$BINARY" ]]; then
  install -m 0755 "$BINARY" "$BIN_DEST"
elif command -v go >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/main.go" ]]; then
  TMP_BIN="$(mktemp)"
  trap 'rm -f "$TMP_BIN"' EXIT
  (cd "$SCRIPT_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$TMP_BIN" .)
  install -m 0755 "$TMP_BIN" "$BIN_DEST"
else
  echo "No --binary supplied and Go toolchain not found." >&2
  exit 1
fi

install -d -m 0750 -o root -g snaprelay "$ETC_DIR"

umask 027
if [[ -n "$AUTH_FILE_SRC" ]]; then
  SECRET="$(tr -d '\r\n' < "$AUTH_FILE_SRC")"
  if [[ ${#SECRET} -lt 16 ]]; then
    echo "Auth secret in $AUTH_FILE_SRC must be at least 16 characters." >&2
    exit 1
  fi
  install -m 0640 -o root -g snaprelay "$AUTH_FILE_SRC" "$AUTH_FILE"
elif [[ ! -s "$AUTH_FILE" ]]; then
  if [[ -f "$ENV_FILE" ]] && grep -q '^SNAPRELAY_RELAY_AUTH=' "$ENV_FILE"; then
    # Migrate legacy env-embedded secret without printing it.
    grep '^SNAPRELAY_RELAY_AUTH=' "$ENV_FILE" | head -n1 | cut -d= -f2- > "$AUTH_FILE"
  else
    openssl rand -hex 24 > "$AUTH_FILE"
  fi
  chown root:snaprelay "$AUTH_FILE"
  chmod 0640 "$AUTH_FILE"
fi

EXTRA_ARGS=""
PIN=""
if [[ $SELF_SIGNED -eq 1 ]]; then
  if [[ -z "$SAN" ]]; then
    echo "--self-signed requires --san <PUBLIC_IP_OR_DOMAIN[,MORE...]>" >&2
    exit 1
  fi
  CERT="$ETC_DIR/relay.crt"
  KEY="$ETC_DIR/relay.key"
  if [[ ! -f "$CERT" || ! -f "$KEY" ]]; then
    SAN_ITEMS=()
    IFS=',' read -r -a RAW_SANS <<< "$SAN"
    for item in "${RAW_SANS[@]}"; do
      trimmed="$(echo "$item" | xargs)"
      [[ -z "$trimmed" ]] && continue
      if [[ "$trimmed" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$trimmed" == *:* ]]; then
        SAN_ITEMS+=("IP:$trimmed")
      else
        SAN_ITEMS+=("DNS:$trimmed")
      fi
    done
    if [[ ${#SAN_ITEMS[@]} -eq 0 ]]; then
      echo "No valid SAN entries provided." >&2
      exit 1
    fi
    SAN_EXT="$(IFS=,; echo "${SAN_ITEMS[*]}")"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "$KEY" -out "$CERT" -days 1825 \
      -subj "/CN=SnapRelay Relay" \
      -addext "subjectAltName=$SAN_EXT" \
      -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1
    chown root:snaprelay "$CERT" "$KEY"
    chmod 0644 "$CERT"
    chmod 0640 "$KEY"
  fi
  PIN="$(openssl x509 -in "$CERT" -outform DER | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n')"
  EXTRA_ARGS="-cert $CERT -key $KEY"
fi

if [[ -n "$TRUSTED_PROXIES" ]]; then
  EXTRA_ARGS="${EXTRA_ARGS:+$EXTRA_ARGS }-trusted-proxies $TRUSTED_PROXIES"
fi

cat > "$ENV_FILE" <<EOF
SNAPRELAY_LISTEN=$LISTEN
SNAPRELAY_MAX_BYTES=$MAX_BYTES
SNAPRELAY_MAX_GLOBAL_BYTES=$MAX_GLOBAL_BYTES
SNAPRELAY_MAX_ROOMS=$MAX_ROOMS
SNAPRELAY_RELAY_AUTH_FILE=$AUTH_FILE
SNAPRELAY_EXTRA_ARGS=$EXTRA_ARGS
EOF
chown root:snaprelay "$ENV_FILE"
chmod 0640 "$ENV_FILE"

install -m 0644 "$SCRIPT_DIR/snaprelay-relay.service" "$SERVICE_DEST"
systemctl daemon-reload
systemctl enable snaprelay-relay.service
systemctl restart snaprelay-relay.service
sleep 1
if ! systemctl is-active --quiet snaprelay-relay.service; then
  journalctl -u snaprelay-relay.service -n 20 --no-pager >&2
  exit 1
fi

echo ""
echo "snaprelay-relay installed and running."
echo "Listen: $LISTEN"
echo "Auth secret file: $AUTH_FILE (mode 0640 root:snaprelay — do not print or commit)"
if [[ -n "$PIN" ]]; then
  echo "TLS SHA-256 Pin: $PIN"
fi
echo "Health check: curl -fsS $([[ $SELF_SIGNED -eq 1 ]] && echo '-k https' || echo 'http')://${LISTEN}/v1/status"

#!/usr/bin/env bash
# One-line installer for standalone R2bX Audit Log Server (ClickHouse + r2bx-auditd).
# Usage:
#   bash install-auditd.sh [--repo svip7788/R2bX] [--version latest] [--port 9100] [--retention-days 30]
set -euo pipefail

REPO="${REPO:-svip7788/R2bX}"
VERSION="${VERSION:-latest}"
LISTEN_PORT="${LISTEN_PORT:-9100}"
RETENTION_DAYS="${RETENTION_DAYS:-30}"
INSTALL_DIR="/etc/r2bx-auditd"
WAL_DIR="/var/lib/r2bx-auditd/wal"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --port) LISTEN_PORT="$2"; shift 2 ;;
    --retention-days) RETENTION_DAYS="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ASSET="r2bx-auditd-linux-64.zip" ;;
  aarch64|arm64) ASSET="r2bx-auditd-linux-arm64-v8a.zip" ;;
  *) echo "Unsupported arch: $ARCH"; exit 1 ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo ">>> Installing Docker..."
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker
fi

mkdir -p "$INSTALL_DIR" "$WAL_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [[ "$VERSION" == "latest" ]]; then
  DL_URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
else
  DL_URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
fi

echo ">>> Downloading ${DL_URL} ..."
curl -fsSL "$DL_URL" -o "${TMP}/pkg.zip"
unzip -o "${TMP}/pkg.zip" -d "${TMP}/pkg"
install -m 0755 "${TMP}/pkg/r2bx-auditd" /usr/local/bin/r2bx-auditd
cp -f "${TMP}/pkg/schema.sql" "${INSTALL_DIR}/schema.sql"
cp -f "${TMP}/pkg/docker-compose.yml" "${INSTALL_DIR}/docker-compose.yml"
cp -f "${TMP}/pkg/storage_s3_r2.xml.example" "${INSTALL_DIR}/storage_s3_r2.xml.example"
cp -f "${TMP}/pkg/r2bx-auditd.service" /etc/systemd/system/r2bx-auditd.service

rand_hex() { openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

if [[ ! -f "${INSTALL_DIR}/auditd.json" ]]; then
  INGEST_TOKEN="$(rand_hex)"
  ADMIN_TOKEN="$(rand_hex)"
  WEB_PASS="$(rand_hex | cut -c1-16)"
  CH_PASS="$(rand_hex | cut -c1-20)"
  echo "CH_PASSWORD=${CH_PASS}" > "${INSTALL_DIR}/.env"
  chmod 600 "${INSTALL_DIR}/.env"
  cat > "${INSTALL_DIR}/auditd.json" <<EOF
{
  "Listen": "0.0.0.0:${LISTEN_PORT}",
  "IngestTokens": ["${INGEST_TOKEN}"],
  "ClickHouse": {
    "Url": "http://127.0.0.1:8123",
    "Database": "r2bx_audit",
    "User": "default",
    "Password": "${CH_PASS}",
    "FlushIntervalMs": 2000,
    "MaxBatchRows": 100000,
    "QueryTimeoutSec": 30,
    "AutoInitSchema": true,
    "RetentionDays": ${RETENTION_DAYS}
  },
  "Wal": {
    "Dir": "${WAL_DIR}",
    "MaxBytes": 21474836480
  },
  "Anomaly": {
    "Enable": true,
    "WindowSec": 60,
    "CooldownSec": 300,
    "CcConnThreshold": 2000,
    "ScanTargetThreshold": 300,
    "UpSpikeBytes": 536870912,
    "WebhookUrl": "",
    "TelegramBotToken": "",
    "TelegramChatId": ""
  },
  "Web": {
    "Enable": true,
    "Username": "admin",
    "Password": "${WEB_PASS}",
    "AdminToken": "${ADMIN_TOKEN}",
    "MaxExportRows": 100000
  }
}
EOF
  chmod 600 "${INSTALL_DIR}/auditd.json"
  NEW_INSTALL=1
else
  NEW_INSTALL=0
fi

echo ">>> Starting ClickHouse via Docker Compose..."
(cd "$INSTALL_DIR" && docker compose up -d)

echo ">>> Waiting for ClickHouse..."
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8123/ping >/dev/null 2>&1; then break; fi
  sleep 1
done

/usr/local/bin/r2bx-auditd init-schema -c "${INSTALL_DIR}/auditd.json"
systemctl daemon-reload
systemctl enable --now r2bx-auditd

echo ""
echo "=========================================================="
echo "  r2bx-auditd 安装完成！"
echo "  配置文件: ${INSTALL_DIR}/auditd.json"
echo "  服务监听: http://YOUR_IP:${LISTEN_PORT}  (建议前挂 Caddy/Nginx HTTPS)"
if [[ "$NEW_INSTALL" == "1" ]]; then
  echo "  Web 管理员: admin / ${WEB_PASS}"
  echo "  节点上报地址: https://YOUR_AUDIT_DOMAIN/api/v1/ingest"
  echo "  节点上报 Token (填到 Xboard-pro 后台): ${INGEST_TOKEN}"
  echo "  Xboard-pro 查询 API Token: ${ADMIN_TOKEN}"
fi
echo "=========================================================="

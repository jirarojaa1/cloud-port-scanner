#!/usr/bin/env bash
set -euo pipefail

# CloudPort Sentinel v3.1 (Enterprise High-Scale Edition) — Ubuntu 24.04 LTS Installer / Upgrader
# Installs: Python 3.12 venv, naabu 2-stage fast scanner + libpcap, Linux sysctl tuning,
#           LimitNOFILE=65535, systemd service, Nginx HTTPS (443) + Security Headers + Rate Limit,
#           In-App Login + 2FA + RBAC + Scope Guard + Webhook Alerts + Audit Log
# Usage: bash deploy/setup_ubuntu24.sh

APP_DIR="/opt/cloud-port-scanner"
SERVICE_NAME="cloudport-sentinel"
RUN_USER="${SUDO_USER:-root}"

echo "================================================================"
echo " CloudPort Sentinel v3.1 — Enterprise Ubuntu 24.04 Installer"
echo " (10,000+ IPs · 2-Stage naabu · sysctl · 2FA/Scope/Alerts/Audit)"
echo "================================================================"

echo "[1/7] Installing system packages (Python 3.12, Nginx, OpenSSL, libpcap)..."
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip curl unzip nginx openssl libpcap-dev

echo "[2/7] Setting timezone to Asia/Bangkok..."
timedatectl set-timezone Asia/Bangkok || true

echo "[3/7] Installing ProjectDiscovery naabu (Stage-1 High-Speed Scanner)..."
if ! command -v naabu >/dev/null 2>&1 && [ ! -x /usr/local/bin/naabu ]; then
  ARCH="$(dpkg --print-architecture)"
  case "${ARCH}" in
    amd64) NAABU_ARCH="linux_amd64" ;;
    arm64) NAABU_ARCH="linux_arm64" ;;
    *) NAABU_ARCH="" ;;
  esac
  if [ -n "${NAABU_ARCH}" ]; then
    NAABU_URL="$(curl -fsSL https://api.github.com/repos/projectdiscovery/naabu/releases/latest \
      | grep -oE "https://github.com/projectdiscovery/naabu/releases/download/[^\"]+_${NAABU_ARCH}\.zip" | head -n 1 || true)"
    if [ -n "${NAABU_URL}" ]; then
      TMP_DIR="$(mktemp -d)"
      if curl -fsSL "${NAABU_URL}" -o "${TMP_DIR}/naabu.zip"; then
        unzip -qo "${TMP_DIR}/naabu.zip" -d "${TMP_DIR}"
        if [ -f "${TMP_DIR}/naabu" ]; then
          install -m 0755 "${TMP_DIR}/naabu" /usr/local/bin/naabu
          echo "OK: Installed naabu to /usr/local/bin/naabu"
        fi
      fi
      rm -rf "${TMP_DIR}"
    else
      echo "INFO: Could not fetch naabu release URL; falling back to built-in Python Chunked Pool."
    fi
  fi
else
  echo "OK: naabu already installed ($(command -v naabu || echo /usr/local/bin/naabu))"
fi

echo "[4/7] Syncing application files to ${APP_DIR}..."
mkdir -p "${APP_DIR}/data"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "${SRC_DIR}" != "${APP_DIR}" ]; then
  cp -a "${SRC_DIR}/app" "${APP_DIR}/"
  cp -a "${SRC_DIR}/config" "${APP_DIR}/"
  cp -a "${SRC_DIR}/static" "${APP_DIR}/"
  cp -a "${SRC_DIR}/deploy" "${APP_DIR}/"
  cp -a "${SRC_DIR}/requirements.txt" "${APP_DIR}/"
  [ -d "${SRC_DIR}/.git" ] && [ ! -d "${APP_DIR}/.git" ] && cp -a "${SRC_DIR}/.git" "${APP_DIR}/" || true
fi
mkdir -p "${APP_DIR}/data"
chown -R "${RUN_USER}:${RUN_USER}" "${APP_DIR}"

echo "[5/7] Updating Python virtual environment..."
if [ ! -d "${APP_DIR}/.venv" ]; then
  python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/pip" install -r "${APP_DIR}/requirements.txt" -q
chown -R "${RUN_USER}:${RUN_USER}" "${APP_DIR}"

echo "[6/7] Applying Linux kernel TCP/Conntrack tuning & configuring systemd (${SERVICE_NAME})..."
if [ -f "${APP_DIR}/deploy/99-cloudport-sentinel.conf" ]; then
  cp "${APP_DIR}/deploy/99-cloudport-sentinel.conf" /etc/sysctl.d/99-cloudport-sentinel.conf
  sysctl --system >/dev/null 2>&1 || true
  echo "OK: Applied /etc/sysctl.d/99-cloudport-sentinel.conf"
fi

cat >/etc/systemd/system/${SERVICE_NAME}.service <<EOF
[Unit]
Description=CloudPort Sentinel v3.1 - Enterprise High-Scale Public Cloud Port Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
Restart=always
RestartSec=5
LimitNOFILE=65535
Environment="TZ=Asia/Bangkok"
Environment="PATH=/usr/local/bin:/usr/bin:/bin"

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}"
systemctl restart "${SERVICE_NAME}"

echo "[7/7] Configuring Nginx HTTPS (port 443) with Security Headers & Login Rate Limit..."
mkdir -p /etc/nginx/ssl
if [ ! -f /etc/nginx/ssl/sentinel.crt ]; then
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout /etc/nginx/ssl/sentinel.key \
    -out /etc/nginx/ssl/sentinel.crt \
    -subj "/CN=cloudport-sentinel" 2>/dev/null
fi

cat >/etc/nginx/sites-available/cloudport-sentinel <<'EOF'
limit_req_zone $binary_remote_addr zone=sentinel_auth:10m rate=10r/m;

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    ssl_certificate /etc/nginx/ssl/sentinel.crt;
    ssl_certificate_key /etc/nginx/ssl/sentinel.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    client_max_body_size 25M;
    server_tokens off;

    add_header X-Frame-Options "DENY" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    location /api/auth/login {
        limit_req zone=sentinel_auth burst=10 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 180s;
    }
}
EOF

rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/cloudport-sentinel /etc/nginx/sites-enabled/
nginx -t
systemctl enable --now nginx
systemctl restart nginx

HEALTH_OK=0
for _ in 1 2 3 4 5 6; do
  if curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 1
done

systemctl is-active --quiet "${SERVICE_NAME}" && echo "OK: ${SERVICE_NAME} is RUNNING (LimitNOFILE=65535 + sysctl tuned)"
if [ "${HEALTH_OK}" -eq 1 ]; then
  echo "OK: API health check PASSED (v3.1.0)"
else
  echo "WARNING: API health check did not respond yet. Check: journalctl -u ${SERVICE_NAME} -n 30"
fi

echo ""
echo "================================================================"
echo " CloudPort Sentinel v3.1 (Enterprise High-Scale) is READY!"
echo " Open: https://<YOUR_PUBLIC_IP>"
echo " Default Admin Login (first run): admin / Admin@2026!"
echo " (Hard Gate will prompt you to set a new password on first login)"
echo "================================================================"

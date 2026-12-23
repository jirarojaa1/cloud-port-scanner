#!/usr/bin/env bash
set -euo pipefail

# CloudPort Sentinel v2 — All-in-One Ubuntu 24.04 LTS Installer / Upgrader
# Handles: Python venv, systemd service, Nginx HTTPS (port 443), and in-app Login + 2FA + RBAC
# Usage: bash deploy/setup_ubuntu24.sh

APP_DIR="/opt/cloud-port-scanner"
SERVICE_NAME="cloudport-sentinel"
RUN_USER="${SUDO_USER:-root}"

echo "================================================================"
echo " CloudPort Sentinel v2 — Ubuntu 24.04 Installer / Upgrader"
echo " (Built-in Login + TOTP 2FA + Admin/Viewer RBAC)"
echo "================================================================"

echo "[1/6] Ensuring system packages (Python 3.12, Nginx, OpenSSL)..."
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip curl nginx openssl

echo "[2/6] Setting timezone to Asia/Bangkok..."
timedatectl set-timezone Asia/Bangkok || true

echo "[3/6] Syncing application files to ${APP_DIR}..."
mkdir -p "${APP_DIR}/data"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "${SRC_DIR}" != "${APP_DIR}" ]; then
  # Preserve existing SQLite database in ${APP_DIR}/data
  cp -a "${SRC_DIR}/app" "${APP_DIR}/"
  cp -a "${SRC_DIR}/config" "${APP_DIR}/"
  cp -a "${SRC_DIR}/static" "${APP_DIR}/"
  cp -a "${SRC_DIR}/deploy" "${APP_DIR}/"
  cp -a "${SRC_DIR}/requirements.txt" "${APP_DIR}/"
  [ -d "${SRC_DIR}/.git" ] && [ ! -d "${APP_DIR}/.git" ] && cp -a "${SRC_DIR}/.git" "${APP_DIR}/" || true
fi
mkdir -p "${APP_DIR}/data"
chown -R "${RUN_USER}:${RUN_USER}" "${APP_DIR}"

echo "[4/6] Updating Python virtual environment..."
if [ ! -d "${APP_DIR}/.venv" ]; then
  python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/pip" install -r "${APP_DIR}/requirements.txt" -q
chown -R "${RUN_USER}:${RUN_USER}" "${APP_DIR}"

echo "[5/6] Configuring systemd service (${SERVICE_NAME}) on 127.0.0.1:8000..."
cat >/etc/systemd/system/${SERVICE_NAME}.service <<EOF
[Unit]
Description=CloudPort Sentinel - Public Cloud Port & Exposure Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
Restart=always
RestartSec=5
Environment="TZ=Asia/Bangkok"

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}"
systemctl restart "${SERVICE_NAME}"

echo "[6/6] Configuring Nginx HTTPS (port 443) for In-App Login + 2FA..."
mkdir -p /etc/nginx/ssl
if [ ! -f /etc/nginx/ssl/sentinel.crt ]; then
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout /etc/nginx/ssl/sentinel.key \
    -out /etc/nginx/ssl/sentinel.crt \
    -subj "/CN=cloudport-sentinel" 2>/dev/null
fi

# Note: Nginx Basic Auth is removed so CloudPort Sentinel's built-in Login + 2FA page handles auth cleanly
cat >/etc/nginx/sites-available/cloudport-sentinel <<'EOF'
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    ssl_certificate /etc/nginx/ssl/sentinel.crt;
    ssl_certificate_key /etc/nginx/ssl/sentinel.key;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 120s;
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

systemctl is-active --quiet "${SERVICE_NAME}" && echo "OK: ${SERVICE_NAME} is RUNNING"
if [ "${HEALTH_OK}" -eq 1 ]; then
  echo "OK: API health check PASSED"
else
  echo "WARNING: API health check did not respond yet. Check: journalctl -u ${SERVICE_NAME} -n 30"
fi

echo ""
echo "================================================================"
echo " CloudPort Sentinel v2 is READY!"
echo " Open: https://<YOUR_PUBLIC_IP>"
echo " Default Admin Login (first run):"
echo "   Username: admin"
echo "   Password: Admin@2026!"
echo " Please change password & enable 2FA under 'ผู้ใช้งาน & 2FA' tab."
echo "================================================================"

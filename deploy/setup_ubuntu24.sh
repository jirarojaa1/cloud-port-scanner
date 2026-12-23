#!/usr/bin/env bash
set -euo pipefail

# CloudPort Sentinel — All-in-One Ubuntu 24.04 LTS Installer (No SSH required)
# Usage: sudo bash deploy/setup_ubuntu24.sh

APP_DIR="/opt/cloud-port-scanner"
SERVICE_NAME="cloudport-sentinel"
RUN_USER="${SUDO_USER:-root}"

echo "================================================================"
echo " CloudPort Sentinel — Ubuntu 24.04 All-in-One Installer"
echo "================================================================"

echo "[1/6] Updating apt packages & installing Python 3.12, Nginx, OpenSSL..."
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip curl nginx apache2-utils openssl

echo "[2/6] Setting timezone to Asia/Bangkok..."
timedatectl set-timezone Asia/Bangkok || true

echo "[3/6] Preparing application directory at ${APP_DIR}..."
mkdir -p "${APP_DIR}/data"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "${SRC_DIR}" != "${APP_DIR}" ]; then
  cp -a "${SRC_DIR}/." "${APP_DIR}/"
fi
mkdir -p "${APP_DIR}/data"
chown -R "${RUN_USER}:${RUN_USER}" "${APP_DIR}"

echo "[4/6] Creating Python virtual environment & installing dependencies..."
python3 -m venv "${APP_DIR}/.venv"
"${APP_DIR}/.venv/bin/pip" install --upgrade pip -q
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

echo "[6/6] Configuring Nginx HTTPS (port 443) + Basic Auth..."
mkdir -p /etc/nginx/ssl
if [ ! -f /etc/nginx/ssl/sentinel.crt ]; then
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout /etc/nginx/ssl/sentinel.key \
    -out /etc/nginx/ssl/sentinel.crt \
    -subj "/CN=cloudport-sentinel" 2>/dev/null
fi

if [ ! -f /etc/nginx/.htpasswd ]; then
  echo ""
  echo ">>> ตั้งรหัสผ่านสำหรับล็อกอินหน้า Web Dashboard (Username: secops) <<<"
  htpasswd -c /etc/nginx/.htpasswd secops
fi

cat >/etc/nginx/sites-available/cloudport-sentinel <<'EOF'
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    ssl_certificate /etc/nginx/ssl/sentinel.crt;
    ssl_certificate_key /etc/nginx/ssl/sentinel.key;

    auth_basic "CloudPort Sentinel";
    auth_basic_user_file /etc/nginx/.htpasswd;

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
  if curl -fsS http://127.0.0.1:8000/api/rules >/dev/null 2>&1; then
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

VM_IP="$(hostname -I | awk '{print $1}')"
echo ""
echo "================================================================"
echo " Installation complete!"
echo " Open Dashboard at: https://<YOUR_PUBLIC_IP>  (or https://${VM_IP})"
echo " Username: secops"
echo "================================================================"

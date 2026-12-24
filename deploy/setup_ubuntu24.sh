#!/usr/bin/env bash
set -euo pipefail

# CloudPort Sentinel v3.2 (Security Hardened Edition) — Ubuntu 24.04 LTS Installer / Upgrader
# Installs: Python 3.12 venv, naabu 2-stage fast scanner + libpcap, dedicated non-root `sentinel` user,
#           systemd sandboxing (CAP_NET_RAW/CAP_NET_ADMIN only), chmod 700/600 DB lockdown,
#           Linux sysctl tuning, Nginx HTTPS (443) + CSP + Permissions-Policy + Auth/2FA Rate Limits,
#           daily SQLite backup cron, unattended security updates, and `sentinel-update` helper.
# Usage: sudo bash deploy/setup_ubuntu24.sh

APP_DIR="/opt/cloud-port-scanner"
SERVICE_NAME="cloudport-sentinel"
RUN_USER="sentinel"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "================================================================"
echo " CloudPort Sentinel v3.2 — Security Hardened Ubuntu 24.04 Setup"
echo " (Non-Root Sandbox · CSP · SSRF/CSRF · 2FA/Scope/Alerts/Audit)"
echo "================================================================"

echo "[1/8] Installing system packages (Python 3.12, Nginx, OpenSSL, libpcap, sqlite3, unattended-upgrades)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip curl unzip nginx openssl libpcap-dev libcap2-bin sqlite3 unattended-upgrades

echo "[2/8] Setting timezone to Asia/Bangkok & creating dedicated system user (${RUN_USER})..."
timedatectl set-timezone Asia/Bangkok || true
if ! id -u "${RUN_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${APP_DIR}" --shell /usr/sbin/nologin --comment "CloudPort Sentinel Service" "${RUN_USER}"
  echo "OK: Created non-root system user '${RUN_USER}'"
else
  echo "OK: System user '${RUN_USER}' already exists"
fi

echo "[3/8] Installing ProjectDiscovery naabu (Stage-1 High-Speed Scanner)..."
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

if [ -x /usr/local/bin/naabu ]; then
  setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/naabu 2>/dev/null || true
fi

echo "[4/8] Syncing application files & locking down permissions (${APP_DIR})..."
mkdir -p "${APP_DIR}/data/backups"
if [ "${SRC_DIR}" != "${APP_DIR}" ]; then
  cp -a "${SRC_DIR}/app" "${APP_DIR}/"
  cp -a "${SRC_DIR}/config" "${APP_DIR}/"
  cp -a "${SRC_DIR}/static" "${APP_DIR}/"
  cp -a "${SRC_DIR}/deploy" "${APP_DIR}/"
  cp -a "${SRC_DIR}/requirements.txt" "${APP_DIR}/"
  [ -d "${SRC_DIR}/.git" ] && [ ! -d "${APP_DIR}/.git" ] && cp -a "${SRC_DIR}/.git" "${APP_DIR}/" || true
fi

echo "[5/8] Updating Python virtual environment..."
if [ ! -d "${APP_DIR}/.venv" ]; then
  python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/pip" install -r "${APP_DIR}/requirements.txt" -q

# Strict least-privilege ownership & database file lockdown
chown -R "${RUN_USER}:${RUN_USER}" "${APP_DIR}"
chmod 750 "${APP_DIR}"
chmod 700 "${APP_DIR}/data" "${APP_DIR}/data/backups"
find "${APP_DIR}/data" -maxdepth 1 -name "sentinel.db*" -exec chmod 600 {} + 2>/dev/null || true

echo "[6/8] Applying Linux kernel sysctl tuning & hardened systemd sandbox (${SERVICE_NAME})..."
if [ -f "${APP_DIR}/deploy/99-cloudport-sentinel.conf" ]; then
  cp "${APP_DIR}/deploy/99-cloudport-sentinel.conf" /etc/sysctl.d/99-cloudport-sentinel.conf
  sysctl --system >/dev/null 2>&1 || true
  echo "OK: Applied /etc/sysctl.d/99-cloudport-sentinel.conf"
fi

cat >/etc/systemd/system/${SERVICE_NAME}.service <<EOF
[Unit]
Description=CloudPort Sentinel v3.2 - Hardened Enterprise Public Cloud Port Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_USER}
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
Restart=always
RestartSec=5
LimitNOFILE=65535
UMask=0077
Environment="TZ=Asia/Bangkok"
Environment="PATH=/usr/local/bin:/usr/bin:/bin"
Environment="SENTINEL_ENABLE_DOCS=0"

# Least-privilege systemd sandboxing (non-root + raw socket caps only for naabu SYN scan)
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictRealtime=true
LockPersonality=true
ReadWritePaths=${APP_DIR}/data

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}"
systemctl restart "${SERVICE_NAME}"

echo "[7/8] Configuring Nginx HTTPS (443) with CSP, Permissions-Policy & Auth/2FA Rate Limits..."
mkdir -p /etc/nginx/ssl
if [ ! -f /etc/nginx/ssl/sentinel.crt ]; then
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout /etc/nginx/ssl/sentinel.key \
    -out /etc/nginx/ssl/sentinel.crt \
    -subj "/CN=cloudport-sentinel" 2>/dev/null
fi
chmod 600 /etc/nginx/ssl/sentinel.key

cat >/etc/nginx/sites-available/cloudport-sentinel <<'EOF'
limit_req_zone $binary_remote_addr zone=sentinel_auth:10m rate=10r/m;
limit_req_zone $binary_remote_addr zone=sentinel_mfa:10m rate=12r/m;

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    ssl_certificate /etc/nginx/ssl/sentinel.crt;
    ssl_certificate_key /etc/nginx/ssl/sentinel.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    client_max_body_size 25M;
    server_tokens off;

    add_header X-Frame-Options "DENY" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' https://www.gstatic.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' blob:; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';" always;

    # Block public API schema/docs endpoints at reverse proxy layer
    location ~ ^/(docs|redoc|openapi\.json)$ {
        return 404;
    }

    location = /api/auth/login {
        limit_req zone=sentinel_auth burst=10 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /api/auth/verify-2fa {
        limit_req zone=sentinel_mfa burst=8 nodelay;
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

echo "[8/8] Configuring daily encrypted-safe SQLite backup cron, auto security updates & sentinel-update..."
cat >/etc/cron.d/cloudport-sentinel-backup <<'EOF'
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
# Daily consistent SQLite online backup at 03:15 Asia/Bangkok (retains 14 days)
15 3 * * * sentinel [ -f /opt/cloud-port-scanner/data/sentinel.db ] && sqlite3 /opt/cloud-port-scanner/data/sentinel.db ".backup '/opt/cloud-port-scanner/data/backups/sentinel-$(date +\%Y\%m\%d).db'" && chmod 600 /opt/cloud-port-scanner/data/backups/sentinel-*.db && find /opt/cloud-port-scanner/data/backups -name "sentinel-*.db" -mtime +14 -delete
EOF
chmod 644 /etc/cron.d/cloudport-sentinel-backup

# Enable Ubuntu unattended security upgrades quietly
cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

# Short noVNC-friendly upgrade helper command (`sudo sentinel-update`)
cat >/usr/local/bin/sentinel-update <<EOF
#!/usr/bin/env bash
set -euo pipefail
REPO_DIR="${SRC_DIR}"
if [ ! -d "\${REPO_DIR}/.git" ] && [ -d "/home/user01/cloud-port-scanner/.git" ]; then
  REPO_DIR="/home/user01/cloud-port-scanner"
fi
echo "Updating CloudPort Sentinel from \${REPO_DIR}..."
git -c safe.directory="\${REPO_DIR}" -C "\${REPO_DIR}" pull --ff-only origin main
bash "\${REPO_DIR}/deploy/setup_ubuntu24.sh"
EOF
chmod 755 /usr/local/bin/sentinel-update

HEALTH_OK=0
for _ in 1 2 3 4 5 6; do
  if curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 1
done

systemctl is-active --quiet "${SERVICE_NAME}" && echo "OK: ${SERVICE_NAME} is RUNNING as '${RUN_USER}' (Hardened Sandbox + LimitNOFILE=65535)"
if [ "${HEALTH_OK}" -eq 1 ]; then
  echo "OK: API health check PASSED (v3.2.0)"
else
  echo "WARNING: API health check did not respond yet. Check: journalctl -u ${SERVICE_NAME} -n 30"
fi

echo ""
echo "================================================================"
echo " CloudPort Sentinel v3.2 (Security Hardened) is READY!"
echo " Open: https://<YOUR_PUBLIC_IP>"
echo " Future 1-word update command: sudo sentinel-update"
echo "================================================================"

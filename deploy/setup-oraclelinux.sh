#!/usr/bin/env bash
# Installs standalone tunnel-gate + Caddy (Cloudflare DNS-01 + On-Demand TLS)
# on Oracle Linux 9.8. Disables frps if previously installed. Never prints secrets.
set -euo pipefail

PANEL_HOST="${PANEL_HOST:-tunnel.example.com}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash setup-oraclelinux.sh" >&2
  exit 1
fi

echo "==> 1. Firewalld ports"
firewall-cmd --permanent --add-port=80/tcp \
  --add-port=443/tcp --add-port=443/udp \
  --add-port=15400-16499/tcp \
  --add-port=20000-20499/tcp \
  --add-port=20500-20999/udp >/dev/null
firewall-cmd --reload >/dev/null

echo "==> 2. Users and directories"
id -u tunnelgate >/dev/null 2>&1 || useradd --system --home /var/lib/tunnel-gate --shell /sbin/nologin tunnelgate
mkdir -p /opt/tunnel-gate /etc/tunnel-gate /etc/caddy /var/lib/tunnel-gate
chown -R tunnelgate:tunnelgate /var/lib/tunnel-gate
chown root:tunnelgate /etc/tunnel-gate
chmod 700 /var/lib/tunnel-gate
chmod 750 /etc/tunnel-gate

echo "==> 3. Generate admin token (idempotent, never printed)"
if [[ ! -s /etc/tunnel-gate/admin_token ]]; then
  openssl rand -hex 32 > /etc/tunnel-gate/admin_token
fi
chown root:tunnelgate /etc/tunnel-gate/admin_token
chmod 640 /etc/tunnel-gate/admin_token

echo "==> 4. Install Caddy with Cloudflare DNS-01 module"
if ! /usr/local/bin/caddy list-modules 2>/dev/null | grep -q 'dns.providers.cloudflare'; then
  curl -fsSL "https://caddyserver.com/api/download?os=linux&arch=amd64&p=github.com%2Fcaddy-dns%2Fcloudflare" \
    -o /usr/local/bin/caddy.tmp
  chmod 755 /usr/local/bin/caddy.tmp
  mv /usr/local/bin/caddy.tmp /usr/local/bin/caddy
fi
command -v restorecon >/dev/null 2>&1 && restorecon -F /usr/local/bin/caddy /opt/tunnel-gate/tunnel-gate 2>/dev/null || true

echo "==> 5. Systemd units (stops/disables frps if present)"
systemctl disable --now frps 2>/dev/null || true

cat > /etc/systemd/system/tunnel-gate.service <<EOF
[Unit]
Description=Standalone multi-domain tunnel gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tunnelgate
Group=tunnelgate
ExecStart=/opt/tunnel-gate/tunnel-gate -addr 127.0.0.1:7501 -http-addr 127.0.0.1:18080 -data /var/lib/tunnel-gate/apps.json -admin-token-file /etc/tunnel-gate/admin_token -panel-host ${PANEL_HOST}
Restart=always
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy reverse proxy (multi-domain TLS)
After=network-online.target tunnel-gate.service
Wants=network-online.target

[Service]
Type=notify
EnvironmentFile=/etc/caddy/caddy.env
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
echo "Setup complete."

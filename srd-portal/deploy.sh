#!/usr/bin/env bash
# Install or update the portal on the Pi. Run from ~/rathena/srd-portal.
set -euo pipefail
cd "$(dirname "$0")"

python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt

# The portal needs only the DB password, not the other rAthena secrets.
if [ ! -f ~/.srd-portal.env ]; then
  (umask 077; grep '^DB_PASS=' ~/.rathena-secrets > ~/.srd-portal.env)
fi
# Session-signing key for GM login: generated here, never printed.
if ! grep -q '^SECRET_KEY=' ~/.srd-portal.env; then
  (umask 077; printf 'SECRET_KEY=%s\n' "$(python3 -c 'import secrets; print(secrets.token_hex(32))')" >> ~/.srd-portal.env)
fi
chmod 600 ~/.srd-portal.env

sed -e "s|__USER__|$(whoami)|g" -e "s|__HOME__|$HOME|g" srd-portal.service \
  | sudo tee /etc/systemd/system/srd-portal.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable srd-portal >/dev/null 2>&1
sudo systemctl restart srd-portal

# Served by nginx over HTTPS on 443 (LAN only); 8080 stays on localhost.
# Needs the cert from certbot first (see README.md).
sudo cp nginx-ragnarok.conf /etc/nginx/sites-available/ragnarok
sudo ln -sf /etc/nginx/sites-available/ragnarok /etc/nginx/sites-enabled/ragnarok
sudo nginx -t -q
sudo systemctl reload nginx
sudo /usr/sbin/ufw allow from 192.168.47.0/24 to any port 443 proto tcp comment "nginx https from LAN" >/dev/null
sudo /usr/sbin/ufw delete allow from 192.168.47.0/24 to any port 8080 proto tcp >/dev/null 2>&1 || true

# Reload nginx whenever certbot renews a cert.
sudo install -m 755 /dev/stdin /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh <<'EOF'
#!/bin/sh
systemctl reload nginx
EOF

systemctl is-active srd-portal

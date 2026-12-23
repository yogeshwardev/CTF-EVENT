#!/usr/bin/env bash
# Creates .env with random secrets. Usage: ./setup.sh [LAB_HOST_IP]
set -euo pipefail
cd "$(dirname "$0")"
if [ -f .env ]; then echo ".env already exists; delete it first to regenerate."; exit 1; fi
host="${1:-}"
if [ -z "$host" ]; then
  host=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' || true)
  host="${host:-192.168.56.1}"
fi
rnd() { head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-"$1"; }
admin_pw=$(rnd 14)
sed -e "s|^LAB_HOST=.*|LAB_HOST=$host|" \
    -e "s|^ADMIN_PASSWORD=.*|ADMIN_PASSWORD=$admin_pw|" \
    -e "s|^SECRET_KEY=.*|SECRET_KEY=$(rnd 48)|" \
    -e "s|^LAB_SECRET=.*|LAB_SECRET=$(rnd 32)|" .env.example > .env
chmod 600 .env
echo "Wrote .env"
echo "  LAB_HOST       = $host   (edit .env if the Kali VMs reach this server on another IP)"
echo "  admin login    = admin / $admin_pw"
echo "Next: docker compose up -d --build"

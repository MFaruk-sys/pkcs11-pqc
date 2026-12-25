#!/bin/sh
set -eu
mkdir -p secrets
for name in user_pin so_pin api_key; do
  if [ ! -f "secrets/$name" ]; then
    openssl rand -hex 16 > "secrets/$name"
    chmod 600 "secrets/$name"
  fi
done
echo "Wrote local development secrets under ./secrets (gitignored)."
echo "docker compose up --build also generates these files on first start if they are missing."

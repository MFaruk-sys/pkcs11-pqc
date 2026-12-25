#!/bin/sh
set -eu

read_secret() {
  file_var="$1"
  eval "file=\${$file_var:-}"
  if [ -z "$file" ] || [ ! -f "$file" ]; then
    echo "missing secret file $file_var" >&2
    exit 1
  fi
  tr -d '\r\n' < "$file"
}

copy_secret() {
  src_var="$1"
  dest="$2"
  eval "src=\${$src_var:-}"
  if [ -z "$src" ] || [ ! -f "$src" ]; then
    echo "missing secret file $src_var" >&2
    exit 1
  fi
  tr -d '\r\n' < "$src" > "$dest"
  chown 10001:10001 "$dest"
  chmod 400 "$dest"
}

ensure_secret() {
  path="$1"
  if [ -s "$path" ]; then
    return
  fi
  mkdir -p "$(dirname "$path")"
  # 16 random bytes, hex-encoded. Values are never printed.
  od -An -tx1 -N 16 /dev/urandom | tr -d ' \n' > "$path"
  # Readable on the host so the operator can copy the API key. The directory stays gitignored.
  chmod 644 "$path"
}

if [ "$(id -u)" = "0" ]; then
  mkdir -p /var/lib/softhsm/tokens /var/lib/kripta /tmp/kripta-secrets /run/secrets
  ensure_secret /run/secrets/user_pin
  ensure_secret /run/secrets/so_pin
  ensure_secret /run/secrets/api_key
  chown -R 10001:10001 /var/lib/softhsm/tokens /var/lib/kripta /tmp/kripta-secrets
  copy_secret PKCS11_USER_PIN_FILE /tmp/kripta-secrets/user_pin
  copy_secret PKCS11_SO_PIN_FILE /tmp/kripta-secrets/so_pin
  copy_secret API_KEY_FILE /tmp/kripta-secrets/api_key
  export PKCS11_USER_PIN_FILE=/tmp/kripta-secrets/user_pin
  export PKCS11_SO_PIN_FILE=/tmp/kripta-secrets/so_pin
  export API_KEY_FILE=/tmp/kripta-secrets/api_key
  exec setpriv --reuid=10001 --regid=10001 --init-groups --inh-caps=-all -- "$0" "$@"
fi

USER_PIN="$(read_secret PKCS11_USER_PIN_FILE)"
SO_PIN="$(read_secret PKCS11_SO_PIN_FILE)"

mkdir -p /var/lib/softhsm/tokens /var/lib/kripta
cat > /tmp/softhsm2.conf <<EOF
directories.tokendir = /var/lib/softhsm/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
EOF
export SOFTHSM2_CONF=/tmp/softhsm2.conf

if ! softhsm2-util --show-slots 2>/dev/null | grep -q "Label:[[:space:]]*kripta"; then
  softhsm2-util --init-token --free --label kripta --so-pin "$SO_PIN" --pin "$USER_PIN" >/dev/null
fi

exec dotnet /app/Kripta.Pkcs11.Api.dll

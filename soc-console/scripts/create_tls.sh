#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="${SOC_TLS_DIR:-$HOME/soc-console/tls}"
mkdir -p "$dir"
chmod 700 "$dir"

for file in ca.key ca.crt server.key server.crt; do
  if [[ -e "$dir/$file" ]]; then
    echo "Đã có $dir/$file. Hãy lưu bộ hiện tại sang thư mục riêng trước khi tạo mới." >&2
    exit 1
  fi
done

work="$(mktemp -d "$dir/.tls.XXXXXX")"
trap 'rm -f -- "$work"/{ca.key,ca.crt,server.key,server.crt,server.csr,server.ext}; rmdir -- "$work"' EXIT

openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 1825 \
  -subj '/CN=SOC Console Local CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$work/ca.key" -out "$work/ca.crt"

openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.csr"
cat > "$work/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
  -set_serial "0x$(openssl rand -hex 16)" -days 365 -sha256 -extfile "$work/server.ext" -out "$work/server.crt"
openssl verify -CAfile "$work/ca.crt" -verify_hostname localhost "$work/server.crt"
for file in ca.key ca.crt server.key server.crt; do
  mv -n -- "$work/$file" "$dir/$file"
done
echo "CA của trình duyệt: $dir/ca.crt"

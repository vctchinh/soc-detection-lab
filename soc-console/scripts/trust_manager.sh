#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="${SOC_TLS_DIR:-$HOME/soc-console/tls}"
mkdir -p "$dir"
chmod 700 "$dir"
temp="$(mktemp "$dir/.manager.XXXXXX")"
trap 'rm -f -- "$temp"' EXIT

docker exec soc-local-wazuh.manager-1 cat /var/ossec/api/configuration/ssl/server.crt > "$temp"
openssl verify -check_ss_sig -verify_hostname "${SOC_MANAGER_TLS_NAME:-localhost}" -CAfile "$temp" "$temp"
openssl x509 -in "$temp" -noout -subject -issuer -fingerprint -sha256
mv -f -- "$temp" "$dir/manager-ca.pem"

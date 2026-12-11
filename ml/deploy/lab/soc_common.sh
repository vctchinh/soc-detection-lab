#!/usr/bin/env bash

lab_scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$lab_scripts/../../.." && pwd)
stack=${SIEM_WAZUH_STACK:-"$repo/wazuh-docker/single-node"}
export SIEM_LAB_HOME=${SIEM_LAB_HOME:-"$HOME/siem-ai"}
export SIEM_LAB_CERTS="$stack/config/wazuh_indexer_ssl_certs"
export SIEM_UID="$(id -u)" SIEM_GID="$(id -g)"

wazuh_compose() {
    docker compose -p soc-local -f "$stack/docker-compose.yml" -f "$stack/compose.lab.yml" "$@"
}

ai_compose() {
    docker compose -p soc-local-ai -f "$lab_scripts/compose.ai.yml" "$@"
}

load_indexer_env() {
    local env_file="$SIEM_LAB_HOME/env"
    if [[ ! -f "$env_file" || $(stat -c '%a' "$env_file") != 600 ]]; then
        printf 'Cần file %s quyền 0600.\n' "$env_file" >&2
        return 1
    fi
    set +x
    if ! bash -n "$env_file" 2>/dev/null; then
        printf 'File env sai cú pháp shell. Kiểm tra giá trị mẫu và dấu nháy.\n' >&2
        return 1
    fi
    set -a
    if ! source "$env_file" 2>/dev/null; then
        set +a
        printf 'Không đọc được cấu hình Indexer từ file env.\n' >&2
        return 1
    fi
    set +a
    if [[ -z ${WAZUH_INDEXER_USER:-} || -z ${WAZUH_INDEXER_PASSWORD:-} ]]; then
        printf 'Thiếu WAZUH_INDEXER_USER hoặc WAZUH_INDEXER_PASSWORD trong env.\n' >&2
        return 1
    fi
    export WAZUH_INDEXER_URL=https://wazuh.indexer:9200
    export WAZUH_INDEXER_CA=/run/siem-ai/certs/root-ca.pem
}

lab_python() {
    docker run --rm --network soc-local_default --entrypoint python \
        --mount "type=bind,source=$repo,target=/app,readonly" \
        --mount "type=bind,source=$SIEM_LAB_CERTS/root-ca.pem,target=$WAZUH_INDEXER_CA,readonly" \
        --env WAZUH_INDEXER_URL --env WAZUH_INDEXER_CA \
        --env WAZUH_INDEXER_USER --env WAZUH_INDEXER_PASSWORD \
        --env WAZUH_DASHBOARD_URL --env WAZUH_DASHBOARD_CA \
        --env WAZUH_DASHBOARD_IMPORT_PATH --env WAZUH_DASHBOARD_TENANT \
        soc-local-ai:python-3.12.3 "$@"
}

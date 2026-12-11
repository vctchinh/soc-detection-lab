#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/soc_common.sh"

wazuh_compose up -d --pull never
load_indexer_env
if [[ -n ${WAZUH_AI_WRITER_USER:-} || -n ${WAZUH_AI_WRITER_PASSWORD:-} ]]; then
    export WAZUH_INDEXER_USER=${WAZUH_AI_WRITER_USER:?missing AI writer user}
    export WAZUH_INDEXER_PASSWORD=${WAZUH_AI_WRITER_PASSWORD:?missing AI writer password}
fi
install -d -m 0700 "$SIEM_LAB_HOME/state-indexer"
ai_compose config --quiet
ai_compose up -d --pull never

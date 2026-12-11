#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/soc_common.sh"

for container in soc-local-ai soc-local-ai-preview; do
    if docker container inspect "$container" >/dev/null 2>&1; then
        docker stop "$container"
    fi
done
wazuh_compose stop

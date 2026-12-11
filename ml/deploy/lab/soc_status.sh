#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/soc_common.sh"

result=0
check() {
    local label=$1
    shift
    if "$@"; then
        printf 'OK   %s\n' "$label"
    else
        result=1
        printf 'FAIL %s\n' "$label"
    fi
}

running() {
    [[ $(docker inspect -f '{{.State.Status}}' "$1" 2>/dev/null) == running ]]
}
agent_active() {
    docker exec soc-local-wazuh.manager-1 /var/ossec/bin/agent_control -i 001 2>/dev/null |
        awk '/Status:[[:space:]]+Active$/ {active=1} END {exit !active}'
}
ai_healthy() {
    [[ $(docker inspect -f '{{.State.Health.Status}} {{.HostConfig.RestartPolicy.Name}}' soc-local-ai 2>/dev/null) == 'healthy unless-stopped' ]]
}
index_counts() {
    load_indexer_env && lab_python -B /app/ml/deploy/lab/indexer_status.py
}

for service in manager indexer dashboard; do
    check "Wazuh $service" running "soc-local-wazuh.$service-1"
done
check 'agent 001 Active' agent_active
check 'soc-local-ai healthy / unless-stopped' ai_healthy
check 'Hai index AI có tài liệu' index_counts
exit "$result"

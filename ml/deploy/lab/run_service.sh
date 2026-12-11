#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
lab="$HOME/siem-ai"
container=soc-local-ai-preview
image=soc-local-ai:python-3.12.3

case "${1:-}" in
  start)
    if docker container inspect "$container" >/dev/null 2>&1; then
      docker start "$container"
    else
      docker run -d --name "$container" --network none --user "$(id -u):$(id -g)" --group-add 999 \
        --cap-drop ALL --security-opt no-new-privileges --stop-timeout 45 \
        --mount "type=volume,source=soc-local_wazuh_logs,target=/wazuh-logs,readonly" \
        --mount "type=bind,source=$repo,target=/app,readonly" \
        --mount "type=bind,source=$lab/artifacts,target=/lab/artifacts,readonly" \
        --mount "type=bind,source=$lab/state,target=/lab/state" \
        --mount "type=bind,source=$lab/preview,target=/lab/preview" "$image"
    fi
    ;;
  stop) docker stop "$container" ;;
  status)
    docker container inspect --format '{{.State.Status}} exit={{.State.ExitCode}}' "$container"
    docker logs --tail 15 "$container"
    ;;
  *) printf 'Usage: %s start|stop|status\n' "$0" >&2; exit 2 ;;
esac

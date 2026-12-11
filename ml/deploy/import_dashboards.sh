#!/usr/bin/env bash
set -euo pipefail
exec "${SIEM_AI_PYTHON:-/opt/siem-ai/runtime/bin/python}" -B "$(dirname -- "$0")/deploy_assets.py" dashboards

#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
manager=${SIEM_MANAGER_CONTAINER:-soc-local-wazuh.manager-1}
readme=$here/../../../README.md
audit_field='^[[:space:]]+audit\.(key|exe|terminal|tty|ppid|name|file\.name):'
failures=0

printf '| Rule mong đợi | Level mong đợi | Rule thực tế / level | Kết quả |\n'
printf '| --- | ---: | --- | --- |\n'
while read -r id level; do
    sample=$here/logtest_samples/$id.txt
    if output=$(docker exec -i "$manager" /var/ossec/bin/wazuh-logtest < "$sample" 2>&1); then
        observed=$(awk -F"'" '/^[[:space:]]+id: / {rule=$2} /^[[:space:]]+level: / && rule {print rule "/" $2; rule=""}' <<< "$output" | awk '!seen[$0]++')
        if grep -Fxq "$id/$level" <<< "$observed"; then
            result=PASS
        else
            result=FAIL
            failures=$((failures+1))
        fi
        printf '| %s | %s | %s | %s |\n' "$id" "$level" "$(paste -sd, <<< "${observed:-—}")" "$result"
        if [[ $id == 100201 || $id == 100203 || $id == 100205 ]]; then
            printf '%s\n' "$output" | grep -E "$audit_field" | sed "s/^/$id /" >&2 || true
        fi
    else
        printf '| %s | %s | wazuh-logtest exit khác 0 | FAIL |\n' "$id" "$level"
        printf '%s\n' "$output" >&2
        failures=$((failures+1))
    fi
done < <(awk -F'|' '$4 ~ /^ *100[0-9][0-9][0-9] *$/ {print $4, $5}' "$readme"; printf '100003 10\n100004 13\n')
if (( failures > 0 )); then
    exit 1
fi

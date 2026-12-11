#!/usr/bin/env bash
set -euo pipefail

manager=192.168.56.1
manager_name=wazuh.manager
event_port=12514
registration_port=12515
agent_name=ubuntu22-victim-lab2
conf=/var/ossec/etc/ossec.conf
keys=/var/ossec/etc/client.keys
certificate=${1:?Supply the verified public enrollment certificate}

[[ $EUID == 0 && -s "$certificate" ]]
timeout 6 openssl s_client -connect "$manager:$registration_port" \
  -servername "$manager_name" -verify_hostname "$manager_name" \
  -CAfile "$certificate" -verify_return_error -brief </dev/null
timeout 5 bash -c "true </dev/tcp/$manager/$event_port"
umask 077
backup=$(mktemp -d /var/backups/siem-ai-wazuh-agent.XXXXXXXX)
cp -a -- "$conf" "$backup/ossec.conf"
cp -a -- "$keys" "$backup/client.keys"
cp -a -- "$conf" "$backup/ossec.conf.new"
printf '%s %s\n' "$manager" "$manager_name" > "$backup/hosts.enrollment"
cat /etc/hosts >> "$backup/hosts.enrollment"

python3 - "$backup/ossec.conf.new" "$manager" "$event_port" <<'PY'
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

path, manager, port = sys.argv[1:]
path = Path(path)
raw = path.read_text(encoding="utf-8")
clients = list(re.finditer(r"<client>.*?</client>", raw, flags=re.S))
if len(clients) != 1:
    raise SystemExit("Expected exactly one client stanza")
match = clients[0]
client = ET.fromstring(match[0])
servers = client.findall("server")
if len(servers) != 1:
    raise SystemExit("Expected exactly one server entry")
server = servers[0]
for tag, value in (("address", manager), ("port", port), ("protocol", "tcp")):
    node = server.find(tag)
    if node is None:
        node = ET.SubElement(server, tag)
    node.text = value
enrollment = client.find("enrollment")
if enrollment is None:
    enrollment = ET.SubElement(client, "enrollment")
enabled = enrollment.find("enabled")
if enabled is None:
    enabled = ET.SubElement(enrollment, "enabled")
enabled.text = "no"
ET.indent(client, space="  ")
replacement = ET.tostring(client, encoding="unicode")
path.write_text(raw[:match.start()] + replacement + raw[match.end():], encoding="utf-8")
PY

rollback() {
  cp -a -- "$backup/ossec.conf" "$conf"
  cp -a -- "$backup/client.keys" "$keys"
  systemctl restart wazuh-agent
  printf 'Restored configuration from %s\n' "$backup" >&2
}
trap rollback ERR
systemctl stop wazuh-agent
timeout 30 unshare --mount --propagation private bash -c '
  set -e
  mount --bind "$1" /etc/hosts
  exec /var/ossec/bin/agent-auth -m "$2" -p "$3" -A "$4" -v "$5"
' _ "$backup/hosts.enrollment" "$manager_name" "$registration_port" "$agent_name" "$certificate"
cp -a -- "$backup/ossec.conf.new" "$conf"
/var/ossec/bin/wazuh-agentd -t
systemctl start wazuh-agent
systemctl is-active --quiet wazuh-agent
trap - ERR
printf 'AGENT_MIGRATION_DONE backup=%s\n' "$backup"

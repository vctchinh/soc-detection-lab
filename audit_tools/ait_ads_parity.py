"""Check field availability and value domains in AIT and local alert cohorts."""

import argparse
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from statistics import median

from ait_ads_audit import Field, alert_source, nested, timestamp

PORTS = ("srcport", "dstport", "src_port", "dest_port")
EVE_TUPLE = tuple(f"data.{p}" for p in ("src_ip", "dest_ip", "src_port", "dest_port", "proto"))
HTTP_FIELDS = ("data.http.http_method", "data.http.status")
PATHS = (
    "decoder.name", "agent.id", "agent.ip", "id", "location", "rule.groups", "rule.level",
    "rule.mitre.id", "input.type", "data.timestamp", "data.srcip", "data.dstip",
    "data.srcport", "data.dstport", "data.protocol", *EVE_TUPLE, "data.alert.signature_id",
    "data.app_proto", *HTTP_FIELDS, "data.dns", "data.srcuser", "data.dstuser", "data.audit.type",
)
AUTH_FAILURE_GROUPS = {"authentication_failed", "authentication_failures", "authentication_failure"}
ALERT_ID = re.compile(r"(\d{10})\.\d+")


def valid_port(value):
    is_integer = type(value) is int or isinstance(value, str) and value.isascii() and value.isdecimal()
    return is_integer and 0 <= int(value) <= 65535


def inspect(files, dataset, coverage, distributions, containers):
    for path in files:
        with path.open("rb") as stream:
            for line in stream:
                alert = json.loads(line)
                if containers is not None:
                    container_hash(alert, "", containers)
                source = alert_source(alert, "wazuh")
                key = f"{dataset}|{source}"
                fields = {field: nested(alert, field) for field in PATHS}
                counts = coverage[key]
                counts["records"] += 1
                counts.update(field for field, value in fields.items() if value is not None)
                counts["eve_parity_tuple"] += all(fields[field] not in (None, "") for field in EVE_TUPLE)
                counts["minimum_source_alert"] += bool(
                    nested(alert, "rule.id") and fields["id"] and fields["agent.id"]
                )
                counts["has_http_pair"] += all(fields[field] is not None for field in HTTP_FIELDS)
                counts["auth_failure_group"] += not AUTH_FAILURE_GROUPS.isdisjoint(fields["rule.groups"] or [])
                if source == "Suricata EVE":
                    location = fields["location"] or ""
                    counts["expected_location"] += location.endswith("/suricata/eve.json")
                for name in PORTS:
                    value = fields[f"data.{name}"]
                    if value is not None:
                        counts[f"{name}_checked"] += 1
                        counts[f"{name}_invalid"] += not valid_port(value)
                categories = distributions[key]
                for category, value in (
                    ("severity", nested(alert, "data.alert.severity")),
                    ("protocol", fields["data.proto"] or fields["data.protocol"]),
                    ("decoder", fields["decoder.name"]),
                ):
                    if value is not None:
                        category_value = str(value).upper() if category == "protocol" else str(value)
                        categories[f"{category}:{category_value}"] += 1


def container_hash(value, path, fields):
    kind = type(value)
    if kind is dict:
        children = value.items()
        value_hash = hash(tuple(sorted(
            (name, container_hash(item, f"{path}.{name}" if path else name, fields))
            for name, item in children
        )))
    elif kind is list:
        value_hash = hash(tuple(container_hash(item, f"{path}[]", fields) for item in value))
    else:
        return hash((kind, value))
    hashed = hash((kind, value_hash))
    if path:
        if path not in fields:
            fields[path] = Field()
        fields[path].record_hash(hashed)
    return hashed


def profile_containers(files):
    fields = {}
    for path in files:
        with path.open("rb") as stream:
            for line in stream:
                container_hash(json.loads(line), "", fields)
    return {path: field.cardinality() for path, field in fields.items()}


def clock_probe(files, sample_size, clock_path):
    profiles = {}
    for path in files:
        months = Counter()
        deltas = []
        count = 0
        with path.open("rb") as stream:
            for line in islice(stream, sample_size):
                count += 1
                alert = json.loads(line)
                clock = timestamp(alert.get(clock_path))
                match = ALERT_ID.fullmatch(alert.get("id", ""))
                if match and clock is not None:
                    epoch = int(match[1])
                    month = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m")
                    months[month] += 1
                    deltas.append(epoch - clock)
        name = path.stem if sample_size else path.parent.name
        profiles[name] = {
            "rows": count, "paired": len(deltas), "months": months,
            "deltas": [min(deltas), median(deltas), max(deltas)] if deltas else [],
        }
    return profiles


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ait", type=Path, default=Path("../datasets/public/AIT-ADS"))
    parser.add_argument("--local", type=Path, default=Path("../datasets/raw"))
    parser.add_argument("--containers", action="store_true", help="profile composite field cardinality")
    parser.add_argument("--clock-probe", action="store_true", help="compare alert ID epoch prefixes to clocks")
    args = parser.parse_args()
    ait_files = sorted(args.ait.rglob("*_wazuh.json"))
    local_files = sorted(args.local.glob("*/alerts.json"))
    if args.clock_probe:
        print(json.dumps({
            "ait": clock_probe(ait_files, 1000, "@timestamp"),
            "local": clock_probe(local_files, None, "timestamp"),
        }, sort_keys=True))
        return
    coverage = defaultdict(Counter)
    distributions = defaultdict(Counter)
    ait_fields = {} if args.containers else None
    local_fields = {} if args.containers else None
    inspect(ait_files, "AIT", coverage, distributions, ait_fields)
    inspect(local_files, "Local", coverage, distributions, local_fields)
    data = {"sources": coverage, "values": distributions}
    if args.containers:
        data["containers"] = {
            "wazuh": {path: field.cardinality() for path, field in ait_fields.items()},
            "aminer": profile_containers(sorted(args.ait.rglob("*_aminer.json"))),
            "local_alert": {path: field.cardinality() for path, field in local_fields.items()},
        }
    print(json.dumps(data, sort_keys=True))


if __name__ == "__main__":
    main()

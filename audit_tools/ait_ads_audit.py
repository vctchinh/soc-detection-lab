"""Streaming, read-only AIT-ADS audit. Writes aggregate evidence to stdout."""

import argparse
import csv
import hashlib
import json
import math
import re
import struct
import tempfile
from bisect import bisect_right
from collections import Counter, defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path

import numpy as np

UTC = timezone.utc
SPECIAL = ("outside", "unlabeled", "ambiguous")
DUP_RECORD = np.dtype([("key", "S16"), ("scenario", "u1"), ("phase", "u1")])
DUP_PACK = struct.Struct("16sBB")
SYSLOG = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d")
AUDIT = re.compile(r"\baudit\((\d+)(?:\.\d+)?:")
ACCESS = re.compile(r"\[(\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")
FAST = re.compile(r"^\d\d/\d\d/\d{4}-\d\d:\d\d:\d\d\.\d+")
EXIM = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d")
FIELDS = {
    "rule.level": int, "rule.id": str, "rule.description": str, "rule.groups": list,
    "rule.firedtimes": int, "rule.mitre.id": list, "rule.mitre.tactic": list,
    "rule.mitre.technique": list, "decoder.name": str, "agent.id": str,
    "agent.name": str, "agent.ip": str, "manager.name": str, "location": str,
    "input.type": str, "full_log": str, "timestamp": str, "@timestamp": str,
    "predecoder.timestamp": str, "data.timestamp": str, "data.srcip": str,
    "data.dstip": str, "data.srcport": (str, int), "data.dstport": (str, int),
    "data.protocol": str, "data.event_type": str, "data.alert.signature": str,
    "data.alert.signature_id": (str, int), "data.alert.severity": (str, int),
    "data.src_ip": str, "data.dest_ip": str, "data.src_port": (str, int),
    "data.dest_port": (str, int), "data.proto": str, "data.http": dict,
    "data.dns": dict, "data.app_proto": str,
}


def serialized(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.blake2b(value, digest_size=16).digest()


def key(value):
    return digest(serialized(value).encode())


@lru_cache(maxsize=8192)
def timestamp(value, hint="iso"):
    try:
        if hint == "iso":
            dt = datetime.fromisoformat(value)
            return dt.timestamp() if dt.tzinfo else None
        if hint == "epoch":
            return value if type(value) in (int, float) and math.isfinite(value) else None
        formats = {
            "syslog": "%Y %b %d %H:%M:%S", "fast": "%m/%d/%Y-%H:%M:%S.%f",
            "access": "%d/%b/%Y:%H:%M:%S %z", "exim": "%Y-%m-%d %H:%M:%S",
            "error": "%b %d %H:%M:%S.%f %Y",
        }
        dt = datetime.strptime("2022 " + value if hint == "syslog" else value, formats[hint])
        return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()
    except (TypeError, ValueError, OverflowError):
        return None


def full_clock(log, embedded, scenario):
    if embedded:
        return timestamp(embedded.get("timestamp"))
    if not isinstance(log, str):
        return None
    if match := SYSLOG.match(log):
        return timestamp(match[0], "syslog") if scenario != "local" else None
    if match := FAST.match(log):
        return timestamp(match[0], "fast")
    if match := AUDIT.search(log, 0, 110):
        return timestamp(int(match[1]), "epoch")
    if match := ACCESS.search(log, 0, 240):
        return timestamp(match[1], "access")
    if match := EXIM.match(log):
        return timestamp(match[0], "exim") if scenario != "local" else None
    if re.match(r"^\[[A-Z][a-z]{2} [A-Z][a-z]{2} ", log):
        return timestamp(log[5:32], "error")
    return None


def nested(obj, name):
    value = obj
    for part in name.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


class Field:
    """Count structural coverage and retain a bounded distinct-value sketch."""

    def __init__(self):
        self.types = Counter()
        self.distinct = set()
        self.bitmap = None
        self.empty = 0
        self.invalid = 0
        self.example = None

    def observe(self, value, path):
        kind = type(value)
        self.types[kind.__name__] += 1
        expected = FIELDS.get(path)
        if value is None:
            return
        if expected and not (kind in expected if isinstance(expected, tuple) else kind is expected):
            self.invalid += 1
        if kind in (dict, list, str) and not value:
            self.empty += 1
        if self.example is None:
            self.example = {str: '"<redacted>"', int: "7", float: "1.25",
                            bool: "true", dict: "{…}", list: "[…]"}.get(kind)
        # Containers have their own coverage. Distinct values are counted for
        # leaves, including scalar values reached through array paths.
        if kind in (dict, list):
            return
        self.record_hash(hash((kind, value)))

    def record_hash(self, hashed):
        if self.bitmap is None:
            self.distinct.add(hashed)
            if len(self.distinct) > 2048:
                self.bitmap = bytearray(1 << 18)
                for item in self.distinct:
                    self.bitmap[item & (len(self.bitmap) - 1)] = 1
                self.distinct.clear()
        else:
            self.bitmap[hashed & (len(self.bitmap) - 1)] = 1

    def cardinality(self):
        cardinality = str(len(self.distinct))
        if self.bitmap is not None:
            size = len(self.bitmap)
            occupied = self.bitmap.count(1)
            cardinality = f"~{round(-size * math.log1p(-occupied / size))}" if occupied < size else f">={size}"
        return cardinality

    def result(self):
        cardinality = self.cardinality()
        if set(self.types) <= {"dict", "list", "NoneType"}:
            cardinality = "—"
        return [dict(self.types), self.empty, self.invalid, cardinality, self.example]


def profile(obj, fields, prefix="", seen=None):
    if seen is None:
        seen = set()
    for name, value in obj.items():
        path = f"{prefix}.{name}" if prefix else name
        observe(value, fields, path, seen)
    return seen


def observe(value, fields, path, seen):
    field = fields.get(path)
    if field is None:
        field = fields[path] = [0, Field()]
    if path not in seen:
        field[0] += 1
        seen.add(path)
    field[1].observe(value, path)
    if isinstance(value, dict):
        profile(value, fields, path, seen)
    elif isinstance(value, list):
        for item in value:
            observe(item, fields, path + "[]", seen)


def read_labels(path):
    by_scenario = defaultdict(list)
    with path.open(newline="", encoding="utf-8") as stream:
        rows = csv.DictReader(stream)
        if rows.fieldnames != ["scenario", "attack", "start", "end"]:
            raise ValueError("Unexpected label header")
        for row in rows:
            start, end = float(row["start"]), float(row["end"])
            if not math.isfinite(start) or not math.isfinite(end) or start >= end:
                raise ValueError("Invalid attack interval")
            by_scenario[row["scenario"]].append((start, end, row["attack"]))
    return {scenario: sorted(rows) for scenario, rows in sorted(by_scenario.items())}


def membership(clock, intervals, starts, overlap):
    if clock is None:
        return "unlabeled"
    if overlap:
        phases = [phase for start, end, phase in intervals if start <= clock < end]
        return "ambiguous" if len(phases) > 1 else phases[0] if phases else "outside"
    index = bisect_right(starts, clock) - 1
    return intervals[index][2] if index >= 0 and clock < intervals[index][1] else "outside"


def alert_source(alert, dataset):
    if dataset == "aminer":
        return "AMiner"
    location = alert.get("location", "")
    data = alert.get("data", {})
    if isinstance(location, str) and location.endswith("/suricata/fast.log"):
        return "Suricata fast"
    if data.get("event_type") == "alert" and isinstance(data.get("alert"), dict):
        return "Suricata EVE"
    if isinstance(location, str) and location.endswith("/suricata/eve.json"):
        return "Suricata other"
    return "Wazuh native"


def eve_match(clock, sid, src, dst):
    if clock is not None and sid and src and dst:
        return key((round(clock * 1_000_000), str(sid), address_only(src), address_only(dst)))
    return None


def address_only(endpoint):
    """Normalize fast.log endpoints with an optional port."""
    if endpoint.startswith("[") and "]" in endpoint:
        endpoint = endpoint[1:endpoint.index("]")]
    if ":" not in endpoint:
        return endpoint
    host, _, port = endpoint.rpartition(":")
    if "." in host and endpoint.count(":") == 1 and port.isdecimal():
        return host
    try:
        return str(ip_address(endpoint))
    except ValueError:
        return endpoint


def fast_signature(value):
    """Extract the signature ID from Suricata fast.log GID:SID:REV."""
    if value is None:
        return None
    parts = str(value).split(":")
    return parts[1] if len(parts) == 3 else parts[0]


def canonical_payload(alert, source, clock):
    if source == "AMiner":
        return source, nested(alert, "AMiner.ID"), clock, nested(alert, "LogData.RawLogData")
    observer = nested(alert, "agent.ip") or nested(alert, "agent.id")
    if source == "Suricata EVE":
        return source, observer, alert["data"]
    return source, observer, alert.get("location"), clock, alert.get("full_log")


def analyze_file(path, dataset, scenario, run, intervals, state, fingerprints, phase_ids, scenario_id):
    total = Counter()
    phases = defaultdict(Counter)
    phase_types = defaultdict(set)
    phase_templates = defaultdict(Counter)
    sensitivity = defaultdict(Counter)
    clock_stats = defaultdict(Counter)
    clocks_minmax = {}
    distribution = defaultdict(Counter)
    source_distribution = defaultdict(lambda: defaultdict(Counter))
    minutes = defaultdict(Counter)
    pairs = defaultdict(Counter)
    distinct_marker = hashlib.sha256()
    starts = [interval[0] for interval in intervals]
    overlap = any(end > later[0] for i, (_, end, _) in enumerate(intervals) for later in intervals[i+1:])
    prior = {}

    with path.open("rb") as stream:
        for line in stream:
            total["lines"] += 1
            distinct_marker.update(line)
            raw = line.rstrip(b"\r\n")
            try:
                record = json.loads(raw)
            except (UnicodeDecodeError, ValueError):
                total["parse_error"] += 1
                continue
            if not isinstance(record, dict):
                total["non_object"] += 1
                continue
            total["records"] += 1
            alert = record.get("_source", record)
            envelope = "wrapped" if "_source" in record else "flat"
            total[envelope] += 1
            profile(record, state[dataset])
            if dataset == "local_eve":
                ts = timestamp(record.get("timestamp"))
                distribution["event_type"][str(record.get("event_type"))] += 1
                if record.get("event_type") == "alert":
                    identifier = eve_match(ts, record.get("alert", {}).get("signature_id"),
                                           record.get("src_ip"), record.get("dest_ip"))
                    if identifier:
                        pairs["raw EVE"][identifier] += 1
                if ts is not None:
                    bounds = clocks_minmax.setdefault("eve", [ts, ts])
                    bounds[:] = min(bounds[0], ts), max(bounds[1], ts)
                continue

            src = alert_source(alert, dataset)
            total[src] += 1
            data = alert.get("data", {})
            rule = alert.get("rule", {})
            decoder = nested(alert, "decoder.name")
            location = alert.get("location")
            log = alert.get("full_log")
            embedded = {}
            if isinstance(log, str) and log.startswith("{"):
                try:
                    embedded = json.loads(log)
                    if not isinstance(embedded, dict):
                        embedded = {}
                except ValueError:
                    total["full_log_json_error"] += 1
            pre = nested(alert, "predecoder.timestamp")
            detected = nested(alert, "LogData.DetectionTimestamp")
            aminer_times = nested(alert, "LogData.Timestamps")
            values = {
                "index": (alert.get("@timestamp"), "iso"),
                "wazuh": (alert.get("timestamp"), "iso"),
                "data": (data.get("timestamp"), "iso"),
                "predecoder": (pre, "fast" if isinstance(pre, str) and "/" in pre else "syslog"),
                "aminer_detection": (detected[-1] if detected else None, "epoch"),
                "aminer_event_last": (aminer_times[-1] if aminer_times else None, "epoch"),
            }
            parsed = {field: timestamp(value, hint) for field, (value, hint) in values.items() if value is not None}
            if log is not None:
                parsed["full_log"] = full_clock(log, embedded, scenario)
            if src == "AMiner":
                primary = "aminer_detection"
            elif scenario == "local":
                primary = "data" if parsed.get("data") is not None else "wazuh"
            else:
                primary = next((field for field in ("data", "predecoder") if field in parsed), "full_log")
            clock = parsed.get(primary)
            parsed["analysis_clock"] = clock
            clock_stats["selected_path"][primary] += 1
            phase = membership(clock, intervals, starts, overlap)
            for field, ts in parsed.items():
                counts = clock_stats[field]
                counts["present"] += 1
                if ts is None:
                    continue
                counts["parsed"] += 1
                bounds = clocks_minmax.setdefault(field, [ts, ts])
                if ts < bounds[0]:
                    bounds[0] = ts
                if ts > bounds[1]:
                    bounds[1] = ts
                if field != "analysis_clock" and clock is not None:
                    counts["paired"] += 1
                    delta = ts - clock
                    counts["equal"] += abs(delta) < 0.0000005
                    counts["within_1s"] += abs(delta) <= 1
                    counts["within_60s"] += abs(delta) <= 60
                    counts["minimum_delta"] = min(counts.get("minimum_delta", delta), delta)
                    counts["maximum_delta"] = max(counts.get("maximum_delta", delta), delta)
                if field in ("index", "data", "predecoder", "full_log") and intervals:
                    alt = membership(ts, intervals, starts, overlap)
                    sensitivity[field][alt] += 1
                    if clock is not None:
                        sensitivity[field]["disagrees"] += alt != phase

            signature = nested(alert, "data.alert.signature_id")
            rule_id = rule.get("id")
            if src == "Suricata fast":
                signature = fast_signature(data.get("id"))
            component = nested(alert, "AnalysisComponent.AnalysisComponentName")
            alert_type = f"{src}:{signature or component or rule_id or '?'}"
            phases[src][phase] += 1
            phase_types[(src, phase)].add(alert_type)
            phase_templates[phase][alert_type] += 1
            d = source_distribution[src]
            metrics = {
                "level": rule.get("level"), "decoder": decoder, "event_type": data.get("event_type"),
                "alert_type": alert_type, "rule_id": rule_id, "location": location,
                "input_type": nested(alert, "input.type"),
            }
            for metric, value in metrics.items():
                d[metric][str(value)] += 1
            for group in set(rule.get("groups", [])):
                d["groups"][str(group)] += 1
            if decoder in ("sshd", "pam", "sudo", "dovecot", "unix_chkpwd") or any(
                "authentication" in str(group) for group in rule.get("groups", [])
            ):
                d["families"]["auth proxy"] += 1
            if decoder == "sshd" or str(data.get("app_proto")).lower() == "ssh":
                d["families"]["SSH proxy"] += 1
            if decoder in ("web-accesslog", "apache-errorlog") or any(
                k in data for k in ("http", "http_method")
            ) or str(data.get("app_proto")).lower() == "http":
                d["families"]["HTTP proxy"] += 1
            if "dns" in data or str(data.get("app_proto")).lower() in ("dns", "doh") or (
                isinstance(location, str) and location.endswith("/dnsmasq.log")
            ):
                d["families"]["DNS proxy"] += 1
            if clock is not None:
                minutes[src][int(clock // 60)] += 1
                if src in prior and clock < prior[src]:
                    d["order"]["clock_regression"] += 1
                prior[src] = clock
            if src == "Suricata EVE":
                total["embedded_eve_alert"] += embedded.get("event_type") == "alert"
                total["embedded_eve_parsed"] += bool(embedded)
                total["embedded_matches_core"] += bool(embedded) and all(
                    str(embedded.get(k)) == str(data.get(k))
                    for k in ("timestamp", "src_ip", "dest_ip", "proto", "src_port", "dest_port")
                ) and str(nested(embedded, "alert.signature_id")) == str(signature)
                pair = eve_match(timestamp(data.get("timestamp")), signature, data.get("src_ip"), data.get("dest_ip"))
                if pair:
                    pairs[src][pair] += 1
            elif src == "Suricata fast":
                pair = eve_match(clock, signature, data.get("srcip"), data.get("dstip"))
                if pair:
                    pairs[src][pair] += 1

            if fingerprints:
                suffix = (scenario_id, phase_ids[phase])
                fingerprints["exact"].write(DUP_PACK.pack(digest(raw), *suffix))
                canonical = canonical_payload(alert, src, clock)
                fingerprints["canonical"].write(DUP_PACK.pack(key(canonical), *suffix))
                if src != "AMiner":
                    feature = (src, decoder, data.get("event_type"),
                               str(data.get("proto") or data.get("protocol") or "").upper(),
                               str(data.get("dest_port") or data.get("dstport") or ""),
                               str(data.get("app_proto") or ""), nested(alert, "data.http.http_method"),
                               nested(alert, "data.http.status"))
                    fingerprints["features"].write(DUP_PACK.pack(key(feature), *suffix))

    for per_source in source_distribution.values():
        for metric, counts in per_source.items():
            distribution[metric].update(counts)
    return {
        "path": str(path), "scenario": scenario, "run": run, "dataset": dataset,
        "bytes": path.stat().st_size, "sha256": distinct_marker.hexdigest(),
        "total": total, "clocks": clock_stats, "ranges": clocks_minmax,
        "phases": phases, "phase_types": {f"{s}|{p}": len(v) for (s,p),v in phase_types.items()},
        "phase_templates": phase_templates, "sensitivity": sensitivity,
        "distribution": distribution, "source_distribution": source_distribution,
        "burst": {s: {"active_minutes": len(v), "peak_per_minute": max(v.values()),
                       "minutes_ge_100": sum(n >= 100 for n in v.values())} for s,v in minutes.items()},
    }, pairs


def fingerprint_summary(path):
    rows = np.fromfile(path, dtype=DUP_RECORD)
    rows.sort(order="key")
    if not rows.size:
        return {}
    ends = np.r_[0, np.flatnonzero(rows["key"][1:] != rows["key"][:-1]) + 1, rows.size]
    sizes = np.diff(ends)
    starts = ends[:-1]
    scenario_bits = np.bitwise_or.reduceat(1 << rows["scenario"].astype(np.uint32), starts)
    phase_bits = np.bitwise_or.reduceat(1 << rows["phase"].astype(np.uint32), starts)
    multi_scenario = (scenario_bits & (scenario_bits - 1)) != 0
    positive_bits = phase_bits & np.uint32(0xFFFFFFF8)
    conflicting = (positive_bits & (positive_bits - 1)) != 0
    with_outside = ((phase_bits & 1) != 0) & (positive_bits != 0)
    mask_counts = Counter(map(int, scenario_bits[multi_scenario]))
    return {
        "rows": int(rows.size), "unique": int(sizes.size),
        "duplicate_groups": int((sizes > 1).sum()), "excess": int(rows.size - sizes.size),
        "cross_scenario_groups": int(multi_scenario.sum()),
        "cross_scenario_rows": int(sizes[multi_scenario].sum()), "scenario_masks": mask_counts,
        "conflicting_positive_phases_groups": int(conflicting.sum()),
        "conflicting_positive_phases_rows": int(sizes[conflicting].sum()),
        "positive_and_outside_groups": int(with_outside.sum()),
    }


def join_summary(left, right):
    both = left.keys() & right.keys()
    return {"left_rows": sum(left.values()), "right_rows": sum(right.values()),
            "shared_keys": len(both), "left_matched_rows": sum(left[k] for k in both),
            "right_matched_rows": sum(right[k] for k in both),
            "paired_minimum": sum(min(left[k],right[k]) for k in both),
            "nonunique_shared_keys": sum(left[k] != 1 or right[k] != 1 for k in both)}


def recheck_suricata(root, labels, phase_ids):
    """Recompute the source-dependent counts without repeating schema profiling."""
    results = {}
    with tempfile.TemporaryDirectory(prefix="ait-ads-canonical-") as temp:
        fingerprint_path = Path(temp) / "canonical"
        with fingerprint_path.open("wb") as fingerprints:
            for scenario_id, (scenario, intervals) in enumerate(labels.items()):
                starts = [start for start, _, _ in intervals]
                overlaps = any(end > later[0] for i, (_, end, _) in enumerate(intervals)
                               for later in intervals[i + 1:])
                pairs = defaultdict(Counter)
                fast_templates = defaultdict(Counter)
                for kind in ("aminer", "wazuh"):
                    path = root / "ait_ads" / f"{scenario}_{kind}.json"
                    with path.open("rb") as stream:
                        for line in stream:
                            alert = json.loads(line)
                            source = alert_source(alert, kind)
                            data = alert.get("data", {})
                            pre = nested(alert, "predecoder.timestamp")
                            if source == "AMiner":
                                clock = timestamp(alert["LogData"]["DetectionTimestamp"][-1], "epoch")
                            elif "timestamp" in data:
                                clock = timestamp(data["timestamp"])
                            elif pre is not None:
                                clock = timestamp(pre, "fast" if "/" in pre else "syslog")
                            else:
                                log = alert.get("full_log")
                                embedded = {}
                                if isinstance(log, str) and log.startswith("{"):
                                    try:
                                        parsed = json.loads(log)
                                        if isinstance(parsed, dict):
                                            embedded = parsed
                                    except ValueError:
                                        pass
                                clock = full_clock(log, embedded, scenario)
                            phase = membership(clock, intervals, starts, overlaps)
                            canonical = key(canonical_payload(alert, source, clock))
                            fingerprints.write(DUP_PACK.pack(canonical, scenario_id, phase_ids[phase]))
                            if source == "Suricata EVE":
                                sid = data["alert"].get("signature_id")
                                pair = eve_match(clock, sid, data.get("src_ip"), data.get("dest_ip"))
                            elif source == "Suricata fast":
                                sid = fast_signature(data.get("id"))
                                rule = nested(alert, "rule.id")
                                fast_templates[phase][f"{source}:{sid or rule or '?'}"] += 1
                                pair = eve_match(clock, sid, data.get("srcip"), data.get("dstip"))
                            else:
                                continue
                            if pair:
                                pairs[source][pair] += 1
                results[scenario] = {
                    "join": join_summary(pairs["Suricata EVE"], pairs["Suricata fast"]),
                    "fast_templates": fast_templates,
                }
        canonical_summary = fingerprint_summary(fingerprint_path)
    return {"scenarios": results, "canonical": canonical_summary}


def recheck_suricata_joins(root, scenarios):
    """Check the two Suricata representations without reprofiling other alerts."""
    results = {}
    for scenario in scenarios:
        pairs = defaultdict(Counter)
        path = root / "ait_ads" / f"{scenario}_wazuh.json"
        with path.open("rb") as stream:
            for line in stream:
                if b"/suricata/eve.json" not in line and b"/suricata/fast.log" not in line:
                    continue
                alert = json.loads(line)
                source = alert_source(alert, "wazuh")
                data = alert.get("data", {})
                if source == "Suricata EVE":
                    clock = timestamp(data.get("timestamp"))
                    pair = eve_match(clock, data["alert"].get("signature_id"), data.get("src_ip"),
                                     data.get("dest_ip"))
                elif source == "Suricata fast":
                    pre = nested(alert, "predecoder.timestamp")
                    clock = timestamp(pre, "fast")
                    pair = eve_match(clock, fast_signature(data.get("id")), data.get("srcip"), data.get("dstip"))
                else:
                    continue
                if pair:
                    pairs[source][pair] += 1
        results[scenario] = join_summary(pairs["Suricata EVE"], pairs["Suricata fast"])
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ait", type=Path, default=Path("../datasets/public/AIT-ADS"))
    parser.add_argument("--local", type=Path, default=Path("../datasets/raw"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--suricata-recheck", action="store_true", help="recompute canonical and Suricata joins")
    mode.add_argument("--suricata-joins", action="store_true", help="recompute only Suricata joins")
    args = parser.parse_args()
    labels_path = args.ait / "labels.csv"
    labels = read_labels(labels_path)
    if args.suricata_joins:
        print(json.dumps(recheck_suricata_joins(args.ait, labels), sort_keys=True))
        return
    phase_ids = {name: i for i, name in enumerate((*SPECIAL, *sorted({p for v in labels.values() for _,_,p in v})))}
    if args.suricata_recheck:
        print(json.dumps(recheck_suricata(args.ait, labels, phase_ids), sort_keys=True))
        return
    schemas = defaultdict(dict)
    results = []
    joins = {}
    with tempfile.TemporaryDirectory(prefix="ait-ads-fingerprints-") as temp:
        paths = {k: Path(temp) / k for k in ("exact", "canonical", "features")}
        outputs = {k: p.open("wb") for k,p in paths.items()}
        try:
            for path in sorted(args.ait.rglob("*.json")):
                scenario, kind = path.stem.rsplit("_", 1)
                summary, pairs = analyze_file(
                    path, kind, scenario, None, labels[scenario], schemas, outputs,
                    phase_ids, list(labels).index(scenario),
                )
                results.append(summary)
                if kind == "wazuh":
                    joins[scenario] = join_summary(pairs["Suricata EVE"], pairs["Suricata fast"])
        finally:
            for stream in outputs.values():
                stream.close()
        duplicates = {name: fingerprint_summary(path) for name,path in paths.items()}
    for run in sorted(path for path in args.local.iterdir() if path.is_dir()):
        by_stream = {}
        for name, dataset in (("alerts.json", "local_alert"), ("eve.json", "local_eve")):
            if (run / name).is_file():
                summary, pairs = analyze_file(run / name, dataset, "local", run.name, [], schemas, {}, phase_ids, 0)
                results.append(summary)
                by_stream.update(pairs)
        empty = Counter()
        joins[run.name] = join_summary(by_stream.get("Suricata EVE", empty), by_stream.get("raw EVE", empty))
    label_bytes = labels_path.read_bytes()
    print(json.dumps({
        "files": results, "labels": labels, "duplicates": duplicates, "joins": joins,
        "schema": {dataset: {path: [count, *field.result()] for path, (count, field) in fields.items()}
                   for dataset, fields in schemas.items()},
        "label_file": {"path": str(labels_path), "bytes": len(label_bytes),
                       "lines": len(label_bytes.splitlines()), "sha256": hashlib.sha256(label_bytes).hexdigest(),
                       "md5": hashlib.md5(label_bytes).hexdigest()},
    }, sort_keys=True))


if __name__ == "__main__":
    main()

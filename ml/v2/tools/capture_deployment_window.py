"""Export a bounded paired EVE/Manager window from readable files."""
import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
from math import isfinite
from os import fstat
from pathlib import Path

from siem_ml.alerts import object_or_empty, timestamp, unwrap

from siem_priority.behavior import parse_eve
from siem_priority.collection import digest, write_json
from siem_priority.pilot import json_line, stage
from siem_priority.shadow import anchor, file_id

PRELUDE = 300
MAX_LINE = 1 << 20
MAX_EXPORT = 64 << 20


def capture(path, feed, start, end, sensor, output, summary_only, manager_agent=None):
    stats, eligible_alerts = Counter(), Counter()
    path = path.resolve()
    exported = output / f"{feed}.jsonl"
    lineage = output / f"{feed}.lineage.jsonl"
    start_prelude = start - PRELUDE
    with ExitStack() as opened:
        source = opened.enter_context(path.open("rb"))
        raw_output = None if summary_only else opened.enter_context(exported.open("xb"))
        pointers = None if summary_only else opened.enter_context(lineage.open("x", encoding="utf-8"))
        original_stat = fstat(source.fileno())
        size = original_stat.st_size
        evidence_anchor = anchor(source, size)
        source.seek(0)
        first, last = None, None
        bytes_exported = 0
        for ordinal, line in enumerate(iter(lambda: source.readline(MAX_LINE + 1), b""), 1):
            if source.tell() > size or not line.endswith(b"\n"):
                stats["prefix_partial_ending"] += 1
                break
            if len(line) > MAX_LINE:
                raise ValueError(f"oversize line in {feed}:{ordinal}")
            try:
                record = unwrap(json.loads(line))
            except ValueError:
                stats["invalid_record"] += 1
                continue
            if manager_agent is not None and object_or_empty(record.get("agent")).get("id") != manager_agent:
                stats["other_manager_agent"] += 1
                continue
            at = timestamp(record.get("timestamp"))
            if at is None or not isfinite(at):
                stats["invalid_clock"] += 1
                continue
            if first is None:
                first = last = at
            else:
                first, last = min(first, at), max(last, at)
            if not start_prelude <= at < end:
                continue
            stage_name = "prelude" if at < start else "target"
            stats[f"{stage_name}_records"] += 1
            family = record.get("event_type")
            if feed == "manager":
                family = object_or_empty(record.get("data")).get("event_type")
            if family == "dns":
                stats[f"{stage_name}_dns"] += 1
            if family == "alert":
                event = parse_eve(record, sensor, clock="manager" if feed == "manager" else "source")
                if event and event.identity:
                    token = sha256(repr(event.identity).encode()).digest()
                    if token in eligible_alerts:
                        stats[f"{stage_name}_duplicate_alert"] += 1
                    eligible_alerts[token] += 1
                    stats[f"{stage_name}_identifiable_eve_alert"] += 1
            bytes_exported += len(line)
            if bytes_exported > MAX_EXPORT:
                raise ValueError("capture export cap reached; choose a shorter window")
            if raw_output:
                raw_output.write(line)
                json_line(pointers, {"original_line": ordinal, "epoch": at, "stage": stage_name})
        if (fstat(source.fileno()).st_size < size or file_id(path.stat()) != file_id(original_stat)
                or anchor(source, size) != evidence_anchor):
            raise ValueError(f"input prefix changed during capture of {feed}; retry on a stable file")
    assets = {} if summary_only else {file.name: digest(file) for file in (exported, lineage)}
    report = {"input": str(path), "inode": file_id(original_stat), "prefix_size": size,
              "prefix_last_256_sha256": evidence_anchor, "clock_extent": [first, last],
              "start_bound_observed": first is not None and first <= start_prelude,
              "end_bound_observed": last is not None and last >= end,
              "selected_bytes": bytes_exported, "counts": dict(stats), "sha256": assets}
    return report, eligible_alerts


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--eve", type=Path, required=True)
    p.add_argument("--manager", type=Path)
    p.add_argument("--manager-agent", help="Wazuh agent ID for the same sensor")
    p.add_argument("--sensor", required=True)
    p.add_argument("--case-ref", required=True)
    p.add_argument("--start", required=True, help="ISO 8601 timestamp with offset")
    p.add_argument("--end", required=True, help="ISO 8601 timestamp with offset")
    p.add_argument("--ruleset", type=Path, action="append", default=[])
    p.add_argument("--summary-only", action="store_true")
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    start, end = timestamp(args.start), timestamp(args.end)
    if start is None or end is None or end <= start:
        p.error("--start and --end require ordered timestamps with offsets")
    if args.manager and args.manager.resolve() == args.eve.resolve():
        p.error("provide distinct EVE and Wazuh Manager files")
    if bool(args.manager) != bool(args.manager_agent):
        p.error("--manager and --manager-agent are required together")
    with stage(args.output) as output:
        feeds, identities = {}, {}
        for feed, source in (("eve", args.eve), ("manager", args.manager)):
            if source is not None:
                feeds[feed], identities[feed] = capture(source, feed, start, end, args.sensor, output,
                                                       args.summary_only, args.manager_agent if feed == "manager" else None)
        paired = None
        if "manager" in identities:
            left, right = identities["eve"], identities["manager"]
            paired = sum(count == right[identity] == 1 for identity, count in left.items())
        write_json(output / "capture_manifest.json", {
            "scope": "acquisition handoff; all rows await external review before use as reference",
            "case_ref": args.case_ref, "sensor": args.sensor, "epoch": [start, end], "prelude_seconds": PRELUDE,
            "ruleset_sha256": {str(path): digest(path) for path in args.ruleset},
            "feeds": feeds,
            "manager_agent": args.manager_agent, "paired_alert_identity_count": paired,
            "pairing_policy": "canonical EVE identity unique in both inputs; same operator-identified sensor/agent; includes prelude"})


if __name__ == "__main__":
    main()

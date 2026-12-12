"""Offline local compatibility, paired EVE field checks and queue rehearsal."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
from time import perf_counter_ns

from audit_ait_lds import EVE_ALERT

from siem_priority import shadow
from siem_priority.behavior import ALERT, BehavioralHistory, parse_eve
from siem_priority.collection import digest, write_json
from siem_priority.if_cli import DEFAULT_CONFIG
from siem_priority.if_evaluation import percentiles
from siem_priority.multi_shadow import MultiObservation
from siem_priority.pilot import json_line, stage
from siem_priority.public_reference import load
from siem_priority.reference import read_config

FIELDS = {"wazuh": "wazuh_level", "anomaly": "normalized_anomaly_score", "hybrid": "hybrid_priority_score"}


def rows(path):
    with path.open("rb") as stream:
        for number, line in enumerate(stream, 1):
            try:
                yield number, json.loads(line)
            except (UnicodeError, ValueError):
                yield number, None


def feature_profile(feature, counts):
    counts.update(name for name, value in feature.items() if value == 1 and (
        name.startswith(("protocol_", "app_proto_", "direction_", "event_type_"))
        or name.endswith(("_not_applicable", "_invalid", "_missing", "_unknown"))))


def native_index(path, observers, full, totals):
    index = {}
    duplicates = set()
    if path is None or not path.is_file():
        return index, duplicates
    if not observers:
        observers = ["single_sensor_cropped"]
    for line, record in rows(path):
        totals["full_eve_physical"] += 1
        if record is None:
            totals["full_eve_invalid_json"] += 1
            continue
        event = parse_eve(record, observers[0], full=True)
        if not event:
            totals["full_eve_out_of_contract"] += 1
            continue
        totals["full_eve_parsed"] += 1
        full[event.kind] += 1
        if event.kind != "alert":
            continue
        for observer in observers:
            alert = parse_eve(record, observer)
            if alert.identity is None:
                continue
            if alert.identity in index:
                duplicates.add(alert.identity)
            else:
                index[alert.identity] = (line, alert)
    return index, duplicates


def collect(source, native, partition, config, output, stats, full, wrapped, parity, timing, links):
    processor = MultiObservation(partition, config["hybrid"])
    source_events = {}
    for number, record in rows(source):
        if record is None:
            continue
        event = parse_eve(record)
        if event and event.representation == "wazuh":
            source_events[number] = event
    index, duplicates = native_index(native, sorted({e.observer for e in source_events.values()}), full, stats)
    context_and_history = defaultdict(lambda: (BehavioralHistory(), BehavioralHistory()))
    for number, record in rows(source):
        started = perf_counter_ns()
        row = processor.process(record)
        timing.append((perf_counter_ns() - started) / 1000)
        stats[f"route:{row.get('route') or 'unsupported'}"] += 1
        stats[f"status:{row['score_status']}"] += 1
        event = source_events.get(number)
        if event:
            stats["eve_wrapped_parsed"] += 1
            stats[f"eve_status:{row['score_status']}"] += 1
            quality = row["evidence"].get("history_quality") or "unavailable"
            stats[f"eve_history:{quality}"] += 1
            feature_profile(event.context, wrapped)
            pair = index.get(event.identity)
            if pair and event.identity not in duplicates:
                native_line, native_event = pair
                left, right = context_and_history[event.observer]
                left_values, left_status = left.observe(native_event)
                right_values, right_status = right.observe(event)
                differences = [name for name in event.context if native_event.context[name] != event.context[name]]
                parity.update(differences)
                stats["eve_native_unique_exact"] += 1
                stats["eve_context_equal"] += not differences
                if left_status == right_status == "warm":
                    stats["eve_history_warm_pairs"] += 1
                    history_fields = left_values.keys() - event.context.keys()
                    stats["eve_history_equal_warm"] += all(left_values[name] == right_values[name] for name in history_fields)
                json_line(links, {"capture": partition, "wazuh_line": number, "eve_line": native_line,
                                  "context_differences": differences, "clock_delta_s": event.event_time - native_event.event_time})
            elif event.identity in duplicates:
                stats["eve_native_ambiguous_exact"] += 1
            else:
                stats["eve_native_unmatched"] += 1
        json_line(output, row)


def public_profile(ads, eve):
    manifest = load(eve / "eve_manifest.json")
    profiles = {}
    for testbed, entry in manifest["testbeds"].items():
        with gzip.open(eve / f"{testbed}.eve-lineage.jsonl.gz", "rt", encoding="utf-8") as stream:
            exact = {row["ads_line"] for line in stream if (row := json.loads(line))["match"] == "exact"}
        features, seen = Counter(), 0
        with (ads / entry["ads_source"]).open("rb") as stream:
            for number, raw in enumerate(stream, 1):
                if number not in exact:
                    continue
                if not EVE_ALERT.search(raw, 0, 20000):
                    raise ValueError("provenance changed for ADS profile")
                event = parse_eve(json.loads(raw))
                if event is None:
                    raise ValueError("exact ADS row is not accepted by EVE adapter")
                feature_profile(event.context, features)
                seen += 1
        if seen != len(exact):
            raise ValueError("missing ADS rows in public profile")
        profiles[testbed] = {"rows": seen, "feature_counts": dict(features)}
    return profiles


def summarize_queue(journal, path):
    ranks = {}
    for name, field in FIELDS.items():
        top = shadow.queue(journal, field, 10)
        write_json(path / f"{name}-top10.json", top)
        ranks[name] = {"rows_returned": len(top),
                       "high_severity_lane": sum(row["queue_lane"] == "wazuh_high_severity" for row in top)}
    return ranks


def shadow_rehearsal(source, path, config):
    consumed = []
    while True:
        processor = MultiObservation(source.parent.name, config["hybrid"])
        result = shadow.poll(source, path, source.parent.name, None, config, processor=processor, limit=64)
        consumed.append(result["consumed"])
        if not result["batch_limit_reached"]:
            repeat = shadow.poll(source, path, source.parent.name, None, config,
                                 processor=MultiObservation(source.parent.name, config["hybrid"]), limit=64)
            consumed.append(repeat["consumed"])
            if repeat["consumed"]:
                raise ValueError("offline rehearsal source changed after drain")
            return consumed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raw", type=Path, required=True)
    p.add_argument("--fresh", type=Path, required=True)
    p.add_argument("--eve", type=Path, required=True)
    p.add_argument("--ads", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    config = read_config(DEFAULT_CONFIG)
    captures = sorted(args.raw.glob("R[1-4]0[1-5]_*/alerts.json"))
    if len(captures) != 20:
        raise ValueError("expected twenty independent historical capture files")
    with stage(args.output) as output:
        historical = output / "rank-input.jsonl"
        stats, full, wrapped, parity, timing = Counter(), Counter(), Counter(), Counter(), []
        input_hashes = {}
        with historical.open("x") as journal, (output / "local-exact-links.jsonl").open("x") as links:
            for source in captures:
                native = source.with_name("eve.json")
                input_hashes[source.parent.name] = {"wazuh_sha256": digest(source), "eve_sha256": digest(native)}
                collect(source, native, source.parent.name, config, journal, stats, full, wrapped, parity, timing, links)
        eve_journal = output / "eve-rank-input.jsonl"
        with historical.open() as journal, eve_journal.open("x") as eve_only:
            for line in journal:
                if json.loads(line)["route"] == ALERT:
                    eve_only.write(line)
        eve_queue = output / "eve-queue"
        eve_queue.mkdir()
        fresh_stats, fresh_full, fresh_wrapped, fresh_parity, fresh_time = Counter(), Counter(), Counter(), Counter(), []
        fresh_wazuh = next(args.fresh.glob("BEN-EVE-WARM-01-*/alerts.json"))
        with (output / "fresh-eve-shadow.jsonl").open("x") as journal, (output / "fresh-exact-links.jsonl").open("x") as links:
            collect(fresh_wazuh, args.fresh / "BEN-EVE-WARM-01/eve.json", fresh_wazuh.parent.name,
                    config, journal, fresh_stats, fresh_full, fresh_wrapped, fresh_parity, fresh_time, links)
        shadow_source = max(captures, key=lambda path: path.stat().st_size)
        write_json(output / "local_compatibility.json", {
            "historical": dict(stats), "historical_inputs": input_hashes,
            "full_eve_types": dict(full), "wrapped_feature_counts": dict(wrapped),
            "paired_context_differences": dict(parity), "handler_latency_us": percentiles(timing),
            "latency_scope": "routing, parsing, feature history and priority abstention in memory; no model inference or disk",
            "wazuh_rankings": summarize_queue(historical, output),
            "eve_only_rankings": summarize_queue(eve_journal, eve_queue),
            "shadow_restart_consumed": shadow_rehearsal(shadow_source, output / "restart-shadow", config),
            "fresh_development": dict(fresh_stats), "fresh_paired_context_differences": dict(fresh_parity),
            "public_alert_only_feature_counts": public_profile(args.ads, args.eve),
            "anomaly_and_hybrid_comparison": "blocked: uncalibrated alert-only route; hybrid queue may retain the protected severity lane",
        })


if __name__ == "__main__":
    main()

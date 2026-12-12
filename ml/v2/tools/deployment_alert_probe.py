"""Profile alert-only cohort feasibility without treating time exclusions as routine truth."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path

from siem_ml.alerts import object_or_empty, timestamp, unwrap

from deployment_dns_probe import records
from siem_priority.behavior import BehavioralHistory, parse_eve, token
from siem_priority.collection import digest, write_json
from siem_priority.if_cli import DEFAULT_CONFIG
from siem_priority.multi_shadow import MultiObservation
from siem_priority.pilot import json_line, stage
from siem_priority.public_reference import load
from siem_priority.reference import read_config
from siem_priority.shadow import queue

GUARD = 300
MINIMUM = {
    "alert_only": {"fit_groups": 2, "fit_warm_rows_per_group": 128, "fit_peers": 3,
                   "calibration_groups": 1, "calibration_warm_rows": 200, "holdout_groups": 1,
                   "holdout_reviewed_rows_for_descriptive_ranking": 30, "context_varying_columns": 4,
                   "prelude_seconds_per_group": 300},
    "eve_dns_host_bound": {"fit_groups": 2, "fit_warm_requests_per_group": 256,
                           "calibration_groups": 1, "calibration_warm_requests": 500,
                           "holdout_groups": 1, "prelude_seconds_per_group": 300}
}


class Profile:
    def __init__(self):
        self.rows = 0
        self.values = set()
        self.combinations = set()
        self.present = Counter()
        self.minima = {}
        self.maxima = {}
        self.proto_sids = defaultdict(set)
        self.signatures = set()

    def add(self, record, event):
        self.rows += 1
        self.values.add(token(repr(tuple(event.context.values()))))
        self.present.update(key for key, value in event.context.items() if value == 1 and (
            key.startswith(("protocol_", "app_proto_", "direction_")) or
            key.endswith(("_missing", "_invalid", "_unknown", "_not_applicable"))))
        for name, value in event.context.items():
            self.minima[name] = min(self.minima.get(name, value), value)
            self.maxima[name] = max(self.maxima.get(name, value), value)
        envelope = unwrap(record)
        data = object_or_empty(envelope.get("data")) or envelope
        alert = object_or_empty(data.get("alert"))
        sid = alert.get("signature_id")
        if type(sid) is int or isinstance(sid, str):
            self.signatures.add(str(sid))
            self.combinations.add(tuple(str(alert.get(key)) for key in ("gid", "signature_id", "rev")))
            self.proto_sids[str(data.get("proto")).casefold()].add(str(sid))

    def report(self):
        return {"rows": self.rows, "distinct_context_vectors": len(self.values),
                "varying_context_columns": sorted(key for key in self.minima if self.minima[key] != self.maxima[key]),
                "context_one_counts": dict(self.present), "observed_sid_count": len(self.signatures),
                "observed_gid_sid_rev_count": len(self.combinations),
                "sid_counts_by_protocol": {key: len(sids) for key, sids in self.proto_sids.items()}}


def public_study(previous, ads_root):
    dataset = load(previous / "prepared" / "dataset_manifest.json")
    manifest = load(previous / "eve" / "eve_manifest.json")
    testbed_entries = {group["testbed"]: group for group in dataset["partitions"].values()}
    aggregate = Profile()
    results = {}
    for testbed, info in manifest["testbeds"].items():
        links_path = previous / "eve" / f"{testbed}.eve-lineage.jsonl.gz"
        with gzip.open(links_path, "rt", encoding="utf-8") as stream:
            links = {row["ads_line"]: row["match"] for line in stream if (row := json.loads(line))}
        ads_path = ads_root / info["ads_source"]
        spans = [tuple(map(timestamp, testbed_entries[testbed][name])) for name in (
            "attack_log_record_range_utc", "ads_phase_envelope_utc")]
        target_sha = testbed_entries[testbed]["ads_source_sha256"][info["ads_source"]]
        if digest(ads_path) != target_sha:
            raise ValueError(f"ADS source drift: {testbed}")
        pipeline, outside, exact = {}, Profile(), Profile()
        counts = Counter()
        with ads_path.open("rb") as stream:
            for line, raw in enumerate(stream, 1):
                match = links.get(line)
                if match is None:
                    continue
                wrapped = json.loads(raw)
                event = parse_eve(wrapped)
                if event is None:
                    raise ValueError(f"known alignment failed to parse: {testbed}:{line}")
                key = (event.observer, event.scope)
                if key not in pipeline:
                    pipeline[key] = BehavioralHistory()
                _, history = pipeline[key].observe(event)
                counts[f"all_{history}"] += 1
                counts[match] += 1
                if match != "exact":
                    continue
                counts[f"exact_{history}"] += 1
                payload = unwrap(wrapped)
                counts["manager_clock_present"] += timestamp(payload.get("timestamp")) is not None
                exact.add(wrapped, event)
                aggregate.add(wrapped, event)
                if all(not lo - GUARD <= event.event_time <= hi + GUARD for lo, hi in spans):
                    outside.add(wrapped, event)
                    counts[f"guarded_unadjudicated_{history}"] += 1
        if sum(counts[mode] for mode in ("exact", "ambiguous_exact", "unmatched")) != len(links):
            raise ValueError(f"not all prior links seen in {testbed}")
        results[testbed] = {"partition_previously_frozen": info["partition"],
                            "full_eve_rows_in_simulation": info["full_eve_audit"]["valid_clock"],
                            "counters": dict(counts), "exact": exact.report(),
                            "guarded_unadjudicated": outside.report(),
                            "accepted_for_reference": 0,
                            "history_clock": "embedded EVE event time in AIT-ADS file order"}
    return results, aggregate


def current_alerts(path):
    profile, identities = Profile(), set()
    for _, record in records(path, targeted=False):
        if isinstance(record, dict) and record.get("event_type") == "alert":
            event = parse_eve(record, "local-observer")
            if event:
                profile.add(record, event)
                if event.identity:
                    identities.add(event.identity[1:])
    return profile, identities


def wrap_paths(path):
    return sorted(path.glob("R[1-4]0[1-5]_*/alerts.json"))


def local_study(raw, warm, benign, truth, output, hybrid):
    proofs = load(truth)
    verified_warm = digest(warm) == proofs["warm_capture"]["sha256"]
    verified_benign = digest(benign) == proofs["ben01_capture_sha256"]
    if not verified_warm or not verified_benign:
        raise ValueError("routine capture differs from frozen provenance")
    historical, verified_routine = Profile(), Profile()
    evidence_clocks = {timestamp(key) for key, value in proofs["warm_source_links"].items()
                       if value["live_matches"] == 1}
    routine_keys = set()
    counts = Counter()
    journal = output / "wazuh-eve-ranked-input.jsonl"
    with journal.open("x", encoding="utf-8") as stream:
        for path in wrap_paths(raw) + [warm, benign]:
            processor = MultiObservation(path.parent.name, hybrid)
            for _, record in records(path, targeted=False):
                if record is None:
                    continue
                event = parse_eve(record, clock="manager")
                if event is None or event.representation != "wazuh":
                    continue
                row = processor.process(record)
                counts["wrapped_eve"] += 1
                counts[f"status_{row['score_status']}"] += 1
                quality = row["evidence"].get("history_quality") or "unavailable"
                counts[f"history_{quality}"] += 1
                if path in (warm, benign):
                    if ((path == warm and event.event_time in evidence_clocks) or
                            (path == benign and proofs["ben01_live_eve_matches"] == 1)):
                        verified_routine.add(record, event)
                        if event.identity:
                            routine_keys.add(event.identity[1:])
                        counts[f"verified_routine_history_{quality}"] += 1
                else:
                    historical.add(record, event)
                json_line(stream, row)
    ranking = {}
    bundles = (("severity", "wazuh_level"), ("anomaly", "normalized_anomaly_score"), ("hybrid", "hybrid_priority_score"))
    for name, field in bundles:
        rows = queue(journal, field, 10)
        write_json(output / f"{name}-top10.json", rows)
        ranking[name] = {"rows": len(rows), "hybrid_ml_rows": sum(row["hybrid_priority_score"] is not None for row in rows),
                         "protected_lane": sum(row["queue_lane"] == "wazuh_high_severity" for row in rows)}
    return historical, verified_routine, routine_keys, counts, ranking


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("previous", "ads", "raw", "warm", "benign", "truth", "live", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--ruleset-file", action="append", type=Path, default=[])
    args = parser.parse_args()
    hybrid = read_config(DEFAULT_CONFIG)["hybrid"]
    with stage(args.output) as output:
        public, public_all = public_study(args.previous, args.ads)
        historical, routine, routine_keys, counts, ranking = local_study(
            args.raw, args.warm, args.benign, args.truth, output, hybrid)
        live, live_keys = current_alerts(args.live)
        write_json(output / "alert_reference_feasibility.json", {
            "public": public, "public_exact_total": public_all.report(),
            "local_historical_wazuh": historical.report(), "local_adjudicated_wazuh_routine": routine.report(),
            "live_native_eve_prefix": live.report(), "local_adjudicated_also_in_live": len(live_keys & routine_keys),
            "sid_overlap": {"historical_local_vs_public": len(historical.signatures & public_all.signatures),
                            "native_live_vs_public": len(live.signatures & public_all.signatures)},
            "ruleset_evidence": {str(path): digest(path) if path.is_file() else None for path in args.ruleset_file},
            "local_counts": dict(counts), "ranking": ranking,
            "admitted_for_alert_training": 0, "training_gate": "BLOCKED",
            "minimum_new_capture": MINIMUM,
            "positive_priority_labels": 0,
            "training_blockers": ["public exact means lineage only; coverage unknown after guards",
                                  "public ADS omits Manager clock and differs from local selection",
                                  "six verified local routine alerts lack warm support and diversity",
                                  "no independent reviewed local calibration/evaluation",
                                  "native live EVE and Wazuh-wrapped EVE are separate feeds until paired exposure is established"]})


if __name__ == "__main__":
    main()

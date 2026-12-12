"""Read-only evidence review and frozen V1 scoring. See the Fresh Evaluation Report."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from unittest.mock import patch

import numpy as np

from siem_ml import artifacts, prediction
from siem_ml.alerts import adapt
from siem_ml.common import digest_file
from siem_ml.features import HISTORY_FIELDS, extract

REPO = Path(__file__).resolve().parents[3]
WORKSPACE = REPO.parent
NATIVE = "BEN-NATIVE-01-20261207T151329Z"
EVE = "BEN-EVE-WARM-01-20261207T155051Z"
NATIVE_TARGET = "1796656436.9930"
EVE_TARGET = "1796658685.21805"
HISTORICAL = REPO / "ml/reports/generated/local-eval-20261205.dB7KGBle"
EARLY_FRESH = WORKSPACE / "fresh-test/BEN-01/alerts.json"
EVIDENCE = WORKSPACE / "evidence"
SSH_FAILURE = re.compile(r"^\w+ +\d+ \d\d:\d\d:\d\d \S+ sshd\[\d+\]: Failed password\b")
POSTHOC = {("R203", 168), ("R204", 55), ("R204", 123), ("R204", 186)}
ACCEPTED = {"scored", "scored_with_unknown_categories"}
CANDIDATES = {"interval-002": "rule_aware", "annotation-002": "random_forest"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def lines(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def write_csv(path, rows):
    with path.open("x", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def capture(folder, run):
    manifest = read_json(folder / "run.json")
    alert_file = folder / "alerts.json"
    raw = alert_file.read_bytes()
    start, end = (manifest[name + "_offset"] for name in ("start", "end"))
    require(manifest["run_id"] == folder.name == run and manifest["scenario"] == run.rsplit("-", 1)[0],
            "Run ID/scenario mismatch")
    require((start["Device"], start["Inode"]) == (end["Device"], end["Inode"]),
            "Device/inode changed")
    require(end["Bytes"] - start["Bytes"] == len(raw) and raw.endswith(b"\n"), "Capture byte range mismatch")
    digest = sha256(raw).hexdigest()
    require((folder / "alerts.sha256").read_text().split() == [digest, "alerts.json"],
            "Capture checksum mismatch")
    rows = lines(alert_file)
    begin = datetime.fromisoformat(manifest["capture_start_utc"])
    finish = datetime.fromisoformat(manifest["capture_end_utc"])
    require(all(begin <= datetime.fromisoformat(row["timestamp"]) <= finish for row in rows),
            "Manager clock outside capture range")
    return rows, {"sha256": digest, "bytes": len(raw), "rows": len(rows),
                  "start_utc": manifest["capture_start_utc"], "end_utc": manifest["capture_end_utc"]}


def eve_key(event):
    return (datetime.fromisoformat(event["timestamp"]).isoformat(), int(Decimal(str(event["flow_id"]))),
            int(event["alert"]["signature_id"]))


def echo_fields(event):
    return (event["src_ip"], event["dest_ip"], event["proto"], int(event["icmp_type"]), int(event["icmp_code"]))


def find_eve(path, events):
    expected = {eve_key(event) for event in events}
    timestamps = {event["timestamp"].encode() for event in events}
    matches = {}
    if not path.is_file():
        return matches
    with path.open("rb") as records:
        for seq, line in enumerate(records, 1):
            if not any(stamp in line for stamp in timestamps):
                continue
            event = json.loads(line)
            if event.get("event_type") == "alert" and eve_key(event) in expected:
                matches.setdefault(eve_key(event), []).append((seq, event))
    return matches


def verify_journal(rows):
    source = EVIDENCE / "BEN-NATIVE-01/sudo-journal.txt"
    saved = source.read_text().splitlines()
    live = subprocess.run(
        ["journalctl", "--utc", "--no-pager", "-t", "sudo", "--since", "2026-12-07 15:13:52 UTC",
         "--until", "2026-12-07 15:14:09 UTC", "-o", "json"],
        check=True, capture_output=True, text=True,
    )
    live_messages = []
    for line in live.stdout.splitlines():
        item = json.loads(line)
        clock = datetime.fromtimestamp(int(item["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc)
        live_messages.append(f"{clock:%b %d %H:%M:%S} {item['_HOSTNAME']} sudo[{item['_PID']}]: {item['MESSAGE']}")
    expectations = {4: (5501, "session opened"), 5: (5502, "session closed"), 6: (5402, "COMMAND=/usr/bin/id")}
    mapping = {}
    for seq, (rule, kind) in expectations.items():
        row = rows[seq - 1]
        log = row["full_log"]
        require(row["location"] == "journald" and row["rule"]["id"] == str(rule)
                and "sudo[6081]:" in log and kind in log and saved.count(log) == 1,
                f"Sudo evidence mismatch at line {seq}")
        mapping[seq] = {"wazuh_id": row["id"], "rule": rule, "event": kind,
                        "journal_line": saved.index(log) + 1, "live_journal_match": live_messages.count(log) == 1}
    require(rows[5]["id"] == NATIVE_TARGET, "Native target ID mismatch")
    return mapping, digest_file(source)


def truth_row(run, seq, row, phase="UNCERTAIN", annotation="UNCERTAIN", context="UNCERTAIN",
              event="unresolved", cohort="unadjudicated", evidence="raw alert only"):
    return {"run": run, "seq": seq, "wazuh_id": row["id"], "interval_phase": phase,
            "annotation_event": annotation, "operational_context": context,
            "observed_event": event, "cohort": cohort, "evidence": evidence}


def freeze(output):
    native, native_integrity = capture(EVIDENCE / NATIVE, NATIVE)
    warm, warm_integrity = capture(EVIDENCE / EVE, EVE)
    journal, journal_hash = verify_journal(native)
    ben, = lines(EARLY_FRESH)
    sensor = EVIDENCE / "BEN-EVE-WARM-01/eve.json"
    warm_events = [row["data"] for row in warm if row["data"].get("event_type") == "alert"]
    require(len(warm_events) == 5, "Expected five EVE rows")
    saved_eve = find_eve(sensor, warm_events)
    live_eve = find_eve(Path("/var/log/suricata/eve.json"), [ben["data"], *warm_events])
    source_links = {}
    for event in warm_events:
        key = eve_key(event)
        (source_seq, original), = saved_eve[key]
        require(echo_fields(event) == echo_fields(original) and echo_fields(event)[2:] == ("ICMP", 8, 0),
                "Sensor echo-request mismatch")
        source_links[event["timestamp"]] = {"saved_line": source_seq,
                                          "live_matches": len(live_eve.get(key, []))}
    ben_matches = live_eve.get(eve_key(ben["data"]), [])
    require(all(echo_fields(item) == echo_fields(ben["data"]) for _, item in ben_matches), "BEN-01 EVE mismatch")
    require(echo_fields(ben["data"])[2:] == ("ICMP", 8, 0), "BEN-01 is not an echo request")

    rows = []
    episodes = []
    for directory in sorted((WORKSPACE / "datasets/raw").iterdir()):
        if not (directory / "SHA256SUMS").is_file():
            continue
        manifest = dict(line.split(maxsplit=1) for line in (directory / "SHA256SUMS").read_text().splitlines())
        require(set(manifest.values()) == {"alerts.json", "eve.json", "run.json", "ground_truth.csv"},
                "Unexpected historical manifest")
        for digest, filename in manifest.items():
            require(digest_file(directory / filename) == digest, "Historical checksum mismatch")
        meta = read_json(directory / "run.json")
        with (directory / "ground_truth.csv").open() as stream:
            episode, = csv.DictReader(stream)
        require(all(meta[field] == episode[field] for field in ("run_id", "scenario", "start_utc", "end_utc"))
                and meta["run_id"] == directory.name, "Historical episode metadata mismatch")
        batch = lines(directory / "alerts.json")
        episodes.append({key: episode[key] for key in ("run_id", "scenario", "start_utc", "end_utc")}
                        | {"rows": len(batch), "interval_phase": "UNCERTAIN", "annotation_phase": "UNCERTAIN",
                           "evidence": "run.json + ground_truth.csv; episode metadata"})
        for seq, row in enumerate(batch, 1):
            truth = truth_row(directory.name, seq, row)
            chosen_posthoc = (directory.name.split("_", 1)[0], seq) in POSTHOC
            if SSH_FAILURE.match(row.get("full_log", "")):
                truth.update(annotation_event="OOT", observed_event="sshd_failed_password",
                             cohort="posthoc_high_score" if chosen_posthoc else "embedded_source_log_review",
                             evidence="original sshd full_log; external host source unavailable")
            else:
                require(not chosen_posthoc, "Posthoc case no longer matches direct source message")
            rows.append(truth)
    require(len(episodes) == 20 and len(rows) == 934, "Unexpected historical corpus size")
    old_missing = WORKSPACE / "datasets/raw/R102_scan_20261119T030144Z/alerts.json"
    snapshot = WORKSPACE / "datasets/snapshots" / old_missing.parent.name / "eve.snapshot.jsonl"
    missing_event = lines(old_missing)[0]["data"]
    recovery = find_eve(snapshot, [missing_event]).get(eve_key(missing_event), [])
    require(len(recovery) == 1, "R102 EVE snapshot linkage is missing or ambiguous")
    recovered = recovery[0][1]
    require(all(recovered[name] == missing_event[name] for name in ("src_ip", "dest_ip", "proto")),
            "R102 EVE endpoint or protocol mismatch")

    rows.append(truth_row("BEN-01", 1, ben, phase="BENIGN", annotation="OOT", context="BENIGN",
                          event="icmp_echo_request", cohort="operator_case_prior_results_known",
                          evidence="operator statement + live EVE" if ben_matches else
                          "operator statement + embedded EVE + prior sensor verification report"))
    for seq, row in enumerate(native, 1):
        if seq in journal:
            event = journal[seq]["event"]
            rows.append(truth_row(NATIVE, seq, row, phase="BENIGN", context="BENIGN", event=event,
                                  annotation="IN-taxonomy" if seq == 6 else "OOT",
                                  cohort="operator_case_prior_results_known",
                                  evidence="run capture + source sudo journal + operator statement"))
        else:
            rows.append(truth_row(NATIVE, seq, row, evidence="capture background"))
    for seq, row in enumerate(warm, 1):
        if row["data"].get("event_type") == "alert":
            rows.append(truth_row(EVE, seq, row, phase="BENIGN", annotation="OOT", context="BENIGN",
                                  event="icmp_echo_request", cohort="operator_case_prior_results_known",
                                  evidence="run capture + independent EVE + operator statement"))
        else:
            rows.append(truth_row(EVE, seq, row, evidence="capture background"))

    output.mkdir()
    write_csv(output / "event_truth.csv", rows)
    write_csv(output / "episode_truth.csv", episodes)
    write_json(output / "truth_freeze.json", {
        "truth_sha256": {name: digest_file(output / name) for name in ("event_truth.csv", "episode_truth.csv")},
        "historical_manifests_checked": len(episodes), "r102_snapshot_line": recovery[0][0],
        "native_capture": native_integrity, "warm_capture": warm_integrity, "native_mapping": journal,
        "saved_sudo_journal_sha256": journal_hash, "saved_eve_sha256": digest_file(sensor),
        "warm_source_links": source_links, "ben01_live_eve_matches": len(ben_matches),
        "ben01_capture_sha256": digest_file(EARLY_FRESH),
        "event_truth_counts": {field: dict(Counter(row[field] for row in rows)) for field in
                               ("cohort", "interval_phase", "annotation_event", "operational_context")},
    })


def trace(loaded, run, rows):
    predictor = prediction.Predictor(loaded, run)
    traces = []

    def observe_features(alert, state, columns):
        names = tuple(dict.fromkeys((*columns, *HISTORY_FIELDS)))
        before = state.watermark
        values = dict(zip(names, extract(alert, state, names), strict=True))
        traces.append({"seq": alert.arrival_seq, "source": alert.source, "observer": alert.observer,
                       "manager_clock": alert.available_at, "event_clock": alert.event_time,
                       "watermark_before": None if before == float("-inf") else before,
                       "watermark_after": state.watermark, "clock_origin": alert.clock_origin,
                       "dedup_key": alert.dedup_key.hex(), "correlation_id": alert.correlation_id,
                       "features": values})
        return tuple(values[name] for name in columns)

    with patch.object(prediction, "extract", observe_features):
        scores = predictor.predict(rows)
    return scores, traces, dict(predictor.history.stats)


def encoded_vector(loaded, features):
    _, preprocessor, contract, _ = loaded
    table = contract.transform({name: np.asarray([features[name]]) for name in contract.columns})
    matrix = preprocessor.transform(table).tocsr()
    return {
        "width": matrix.shape[1],
        "indices": matrix.indices.tolist(),
        "values": matrix.data.tolist(),
    }


def joined_predictions(loaded, run, raw, predicted):
    counts = Counter()
    output = []
    metadata = loaded[3]
    for seq, (row, result) in enumerate(zip(raw, predicted, strict=True), 1):
        alert = adapt(row, domain="local", partition=run, ordinal=seq)
        require((result["partition"], result["arrival_seq"], result["dedup_key"],
                 result["correlation_id"], result["source_kind"]) ==
                (run, seq, alert.dedup_key.hex(), alert.correlation_id, alert.source), "Prediction join mismatch")
        require((result["model_version"], result["label_policy"], result["taxonomy_version"]) ==
                (metadata["model_version"], metadata["target_kind"], metadata["taxonomy_version"]),
                "Prediction metadata mismatch")
        vector = result["class_scores"] or {}
        top = max(vector, key=vector.get) if vector else None
        if vector:
            require(set(vector) == set(metadata["taxonomy"]), "Score taxonomy mismatch")
            require((result["score_status"] in ACCEPTED) ==
                    (vector[top] >= metadata["confidence_threshold"]), "Confidence status mismatch")
        counts["rows"] += 1
        counts[result["score_status"]] += 1
        counts["unseen"] += bool(result.get("unseen_feature_categories"))
        output.append(result | {"wazuh_id": row["id"], "rule_id": row["rule"]["id"],
                                "top_class": top, "top_score": vector.get(top)})
    require(counts["rows"] == len({row["dedup_key"] for row in output}), "Unexpected dedup collision")
    return output, dict(counts)


def score(output, native_replay, eve_replay):
    frozen = read_json(output / "truth_freeze.json")
    for name, expected in frozen["truth_sha256"].items():
        require(digest_file(output / name) == expected, "Ground truth changed since freeze")
    native_folder = native_replay / "input" / NATIVE
    warm_folder = eve_replay / "warm" / EVE
    native, native_integrity = capture(native_folder, NATIVE)
    warm, warm_integrity = capture(warm_folder, EVE)
    for folder, run, observed, label in ((native_folder, NATIVE, native_integrity, "native"),
                                         (warm_folder, EVE, warm_integrity, "warm")):
        require(observed == frozen[label + "_capture"], "Replay capture differs from frozen capture")
        for member in ("run.json", "alerts.sha256"):
            require((folder / member).read_bytes() == (EVIDENCE / run / member).read_bytes(),
                    f"Replay provenance mismatch: {member}")
    target_seq, = [seq for seq, row in enumerate(warm, 1) if row["id"] == EVE_TARGET]
    cold_file = eve_replay / "cold" / EVE / "alerts.json"
    warm_file = warm_folder / "alerts.json"
    require(cold_file.read_bytes() == warm_file.read_bytes().splitlines(keepends=True)[target_seq - 1],
            "Cold target differs from warm alert bytes")
    cold = lines(cold_file)
    results, target_results, feature_traces, integrity = {}, {}, {}, {}
    new_predictions = {}
    for version, winner in CANDIDATES.items():
        for candidate in (winner, "rule_only"):
            label = f"{version}.{candidate}"
            bundle = REPO / "ml/artifacts/ait-base-ai-v1" / version / candidate
            selection = read_json(bundle.parent / "selection.json")
            manifest = digest_file(bundle / "SHA256.json")
            require(selection["winner"] == winner and selection["bundle_manifest_sha256"][candidate] == manifest,
                    "Bundle does not match frozen selection")
            loaded = artifacts.load(bundle, trusted=True)
            integrity[label] = {"manifest_sha256": manifest, "columns": list(loaded[2].columns),
                                "threshold": loaded[3]["confidence_threshold"], "history": loaded[3]["history"]}
            raw_native, results["native." + label] = joined_predictions(
                loaded, NATIVE, native, lines(native_replay / f"{label}.jsonl"))
            target_results["native." + label] = next(row for row in raw_native if row["wazuh_id"] == NATIVE_TARGET)
            for mode, batch, index in (("warm", warm, target_seq - 1), ("cold", cold, 0)):
                key = mode + "." + label
                scores, traces, counters = trace(loaded, EVE, batch)
                scores = [{"partition": EVE} | row for row in scores]
                feature_traces[key] = {
                    "rows": traces, "history_counters": counters,
                    "target_estimator_vector": encoded_vector(loaded, traces[index]["features"]),
                }
                if candidate == winner:
                    require(scores == lines(eve_replay / f"{key}.jsonl"), "Saved winner replay differs")
                else:
                    new_predictions[key] = scores
                joined, results[key] = joined_predictions(loaded, EVE, batch, scores)
                target_results[key] = joined[index]
            eve_only = [row for row in warm[:target_seq] if row["data"].get("event_type") == "alert"]
            without_native, eve_trace, _ = trace(loaded, EVE, eve_only)
            features = feature_traces["warm." + label]["rows"][target_seq - 1]["features"]
            require(features == eve_trace[-1]["features"] and
                    without_native[-1]["class_scores"] == target_results["warm." + label]["class_scores"],
                    "Removing native rows changed the EVE target")
    annotation = "annotation-002.random_forest"
    warm_trace = feature_traces[f"warm.{annotation}"]["rows"][target_seq - 1]
    cold_trace = feature_traces[f"cold.{annotation}"]["rows"][0]
    prior_rows = feature_traces[f"warm.{annotation}"]["rows"][:target_seq - 1]
    windows = {}
    for seconds in (60, 300):
        priors = [row["seq"] for row in prior_rows
                  if (row["observer"], row["source"]) == (warm_trace["observer"], warm_trace["source"])
                  and warm_trace["manager_clock"] - seconds < row["manager_clock"] <= warm_trace["manager_clock"]]
        require(len(priors) == warm_trace["features"][f"prior_{seconds}s"]
                and cold_trace["features"][f"prior_{seconds}s"] == 0, "Independent prior count disagrees")
        windows[seconds] = priors
    require(cold_trace["dedup_key"] == warm_trace["dedup_key"]
            and cold_trace["correlation_id"] == warm_trace["correlation_id"], "Canonical target identity mismatch")
    score_changes = {}
    for version, winner in CANDIDATES.items():
        for candidate in (winner, "rule_only"):
            label = f"{version}.{candidate}"
            before = target_results["cold." + label]["class_scores"]
            after = target_results["warm." + label]["class_scores"]
            score_changes[label] = {name: after[name] - before[name] for name in before}
            require(any(score_changes[label].values()) == (label == annotation),
                    "Unexpected cold/warm score change")
    write_json(output / "feature_traces.json", feature_traces)
    write_json(output / "warm_cold_rule_only_predictions.json", new_predictions)
    write_json(output / "fresh_summary.json", {"integrity": integrity, "counts": results, "targets": target_results,
               "cold_bytes_equal_warm_line": True, "eve_only_counterfactual_exact": True,
               "warm_target_priors": windows, "warm_minus_cold_class_scores": score_changes,
               "history_comparison": {key: [cold_trace["features"][key], warm_trace["features"][key]]
                                      for key in HISTORY_FIELDS}})


def compare(output, native_replay, eve_replay):
    frozen = read_json(output / "truth_freeze.json")
    for name, expected in frozen["truth_sha256"].items():
        require(digest_file(output / name) == expected, "Ground truth changed since freeze")
    with (output / "event_truth.csv").open() as stream:
        cohort = list(csv.DictReader(stream))
    with (HISTORICAL / "historical_lineage.csv").open() as stream:
        historical = {(row["run_id"], int(row["arrival_seq"])): row for row in csv.DictReader(stream)}
    baselines = read_json(output / "warm_cold_rule_only_predictions.json")
    summary = {}
    for version, winner in CANDIDATES.items():
        policy = version.split("-")[0]
        for candidate in (winner, "rule_only"):
            name = f"{version}.{candidate}"
            if candidate == winner:
                old = REPO / f"ml/artifacts/work/stabilize-v1/shadow-{policy}.jsonl"
                warm = lines(eve_replay / f"warm.{name}.jsonl")
            else:
                old = HISTORICAL / f"{policy}.rule_only.jsonl"
                warm = baselines[f"warm.{name}"]
            ben, = lines(HISTORICAL / f"ben.{policy}.{candidate}.jsonl")
            predictions = {(row["partition"], row["arrival_seq"]): row for row in
                           [*lines(old), *lines(native_replay / f"{name}.jsonl"), *warm]}
            predictions["BEN-01", 1] = ben
            require(len(predictions) == len(cohort), "Prediction/cohort row count differs")
            counts = {}
            for truth in cohort:
                key = (truth["run"], int(truth["seq"]))
                row = predictions[key]
                if key in historical:
                    lineage = historical[key]
                    require(truth["wazuh_id"] == lineage["alert_id"] and row["dedup_key"] == lineage["dedup_key"],
                            "Historical prediction lineage mismatch")
                if truth["cohort"] == "unadjudicated":
                    continue
                accepted = row["score_status"] in ACCEPTED
                cohort_key = "/".join((truth["cohort"], truth["observed_event"]))
                group = counts.setdefault(cohort_key, Counter())
                group["rows"] += 1
                group["accepted" if accepted else "abstain"] += 1
                if accepted:
                    top_class = max(row["class_scores"], key=row["class_scores"].get)
                    group[f"accepted:{top_class}"] += 1
                    group["accepted_top_score_at_least_0.90"] += row["class_scores"][top_class] >= 0.90
            summary[name] = {key: dict(count) for key, count in counts.items()}
    write_json(output / "cohort_observations.json", summary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("freeze", "score", "compare"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--native-replay", type=Path, default=WORKSPACE / "fresh-local-eval.Rsis7xI0")
    parser.add_argument("--eve-replay", type=Path, default=WORKSPACE / "warm-local-eval.A5yjQjyJ")
    args = parser.parse_args()
    os.umask(0o077)
    if args.mode == "freeze":
        freeze(args.output)
    elif args.mode == "score":
        score(args.output, args.native_replay, args.eve_replay)
    else:
        compare(args.output, args.native_replay, args.eve_replay)

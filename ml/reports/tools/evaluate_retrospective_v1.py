"""Lock source-only V1 retrospective labels, then score the frozen local bundles."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from hashlib import file_digest, sha256
from itertools import islice
import json
from pathlib import Path
import re
from xml.sax.saxutils import escape

REPO = Path(__file__).resolve().parents[3]
WORK = REPO.parent
RAW = WORK / "datasets/raw"
SNAP = WORK / "datasets/snapshots"
ARTIFACTS = REPO / "ml/artifacts/ait-base-ai-v1"
OLD = REPO / "ml/reports/generated/local-eval-20261205.dB7KGBle"
TAXONOMY_PATH = REPO / "ml/configs/training.json"
POLICIES = ("interval", "annotation")
STATUS = ("verified_in_taxonomy", "verified_out_of_taxonomy", "benign", "ambiguous", "insufficient_evidence")
BRANCH = "__abstain__"
SSH = re.compile(r"^(?P<clock>[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) \S+ sshd\[(?P<pid>\d+)\]: (?P<body>.*)$")
PEER = re.compile(r"(?:\bfrom |\brhost=)(\d+\.\d+\.\d+\.\d+)(?=\s|$)")
RULEBOOK = {
    "unit": "One Wazuh Manager record. Linked aliases remain in primary metrics and are collapsed in sensitivity metrics.",
    "interval": "Assign a phase only for a source-observed action tied to its run by endpoint and event clock. Map confirmed online SSH attempts within the lab cracking phase to credential_activity.",
    "annotation": "Assign an exact event category. Direct sshd/PAM outcomes have no frozen Annotation category. Session/authentication events have no implied elevated command.",
    "scan": "TCP in R101/R102, exact sensor identity, expected directed pair and episode bounds, with at least 10 destination ports in sensor flow evidence. Maps to network_service_recon and service_scan. No extrapolation to ambiguous ICMP, UDP or off-window activity.",
    "http": "Require exact standalone sensor alert, linked standalone HTTP transaction by directed flow and tx id, same method/path, repeated GET to the documented lab endpoint inside the run. Out of both taxonomies.",
    "tls": "TLS SNI and timing support a hypothesis but do not identify the encrypted application action or establish its purpose. Keep ambiguous.",
    "native_timing": "Resolve source syslog timestamp using UTC or lab UTC+7 only, uniquely within 0–100 seconds before Manager timestamp. Use inclusive declared episode bounds. Peer from source body or an unambiguous same-run sshd PID with direct source peer.",
    "benign": "Requires independent authorized context for that exact alert. Being outside the run window does not establish benign.",
    "review": "Source-based retrospective adjudication. Operator confirmation pending on every row. Unresolved rows remain explicitly unlabeled.",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_text())


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def doc(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, ensure_ascii=False, allow_nan=False)
        f.write("\n")


def csvfile(path, rows, fields=None):
    with path.open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields or list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def timestamp(s):
    return datetime.fromisoformat(s).astimezone(timezone.utc)


def ref(path, line=None):
    value = "../" + str(path.relative_to(WORK)) if not path.is_relative_to(REPO) else str(path.relative_to(REPO))
    return value if line is None else f"{value}#L{line}"


def inventory():
    records = []
    for root, kind in ((REPO / "scripts", "historical_script_or_helper"), (REPO / "attack", "historical_script_or_context"),
                       (RAW, "historical_run_file"), (SNAP, "cumulative_snapshot"),
                       (WORK / "evidence", "other_local_evidence"), (WORK / "fresh-test", "fresh_not_historical")):
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            size = p.stat().st_size
            records.append({"path": ref(p), "category": kind, "bytes": size,
                            "sha256": digest(p) if kind != "cumulative_snapshot" and size <= 100 * 1024**2 else None})
    return records


def flow(row):
    return (int(Decimal(str(row["flow_id"]))), row["src_ip"], row["dest_ip"], row["proto"].upper(),
            str(row.get("src_port") or ""), str(row.get("dest_port") or ""))


def sensor_key(row):
    return flow(row), timestamp(row["timestamp"]), str(row["alert"]["signature_id"]), str(row.get("tx_id", ""))


def sensor_scan(path, expected, metadata):
    counts, links, transactions = Counter(), defaultdict(list), defaultdict(list)
    ports = {}
    start, end = map(timestamp, (metadata["start_utc"], metadata["end_utc"]))
    seen_flows = {key[0] for key in expected}
    with path.open("rb") as f:
        for line, raw in enumerate(f, 1):
            try:
                row = json.loads(raw)
                kind = row["event_type"]
                counts[kind] += 1
                if kind == "stats":
                    continue
                if kind == "alert":
                    key = sensor_key(row)
                    if key in expected:
                        links[key].append((ref(path, line), row))
                if metadata["scenario"] == "network_service_scanning" and kind in ("flow", "alert"):
                    if row.get("proto") == "TCP" and row.get("src_ip") == metadata["attacker"] and row.get("dest_ip") == metadata["target"]:
                        at = timestamp(row.get("flow", {}).get("start") or row["timestamp"])
                        if start <= at <= end:
                            ports.setdefault(row["dest_port"], ref(path, line))
                if kind == "http" and flow(row) in seen_flows:
                    transactions[flow(row), str(row.get("tx_id", ""))].append((ref(path, line), row["http"]))
            except (TypeError, KeyError, ValueError, ArithmeticError):
                counts["invalid_or_incomplete"] += 1
    return counts, links, transactions, ports


def native_detail(record):
    match = SSH.fullmatch(record.get("full_log", ""))
    if not match:
        return None
    body = match["body"]
    lower = body.lower()
    if lower.startswith("failed password "):
        kind = "ssh_password_failure"
    elif "sshd:auth" in lower and "authentication failure" in lower or re.match(r"pam \d+ more authentication failures", lower):
        kind = "ssh_pam_auth_failure"
    elif "maximum authentication attempts exceeded" in lower or "too many authentication failures" in lower:
        kind = "ssh_auth_failure_limit"
    elif lower.startswith("accepted password "):
        kind = "ssh_password_accepted"
    elif "sshd:session" in lower and "session opened" in lower:
        kind = "ssh_session_opened"
    elif "sshd:session" in lower and "session closed" in lower:
        kind = "ssh_session_closed"
    else:
        return None
    at = timestamp(record["timestamp"])
    clock = datetime.strptime(f"{at.year} {match['clock']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    choices = [clock - timedelta(hours=offset) for offset in (0, 7)
               if 0 <= (at - (clock - timedelta(hours=offset))).total_seconds() <= 100]
    return {"kind": kind, "pid": match["pid"], "time": choices[0] if len(choices) == 1 else None,
            "peer": m[1] if (m := PEER.search(body)) else None, "body": " ".join(body.split())}


def outcome(status, reason, label=""):
    return {"label_status": status, "ground_truth_label": label, "rationale": reason}


def adjudicate(run, rows):
    start, end = map(timestamp, (run["start_utc"], run["end_utc"]))
    mgr, eve = rows / "alerts.json", rows / "eve.json"
    records = [json.loads(line) for line in mgr.read_bytes().splitlines()]
    expected = {sensor_key(r["data"]) for r in records if r.get("data", {}).get("event_type") == "alert"}
    counts, links, transactions, ports = sensor_scan(eve, expected, run)
    recovered = []
    if rows.name.startswith("R102_") and expected - links.keys():
        snapshot = SNAP / rows.name / "eve.snapshot.jsonl"
        missing = expected - links.keys()
        with snapshot.open("rb") as stream:
            for index, line in enumerate(stream, 1):
                if b'"event_type":"alert"' not in line and b'"event_type": "alert"' not in line:
                    continue
                try:
                    raw = json.loads(line)
                    key = sensor_key(raw)
                    if key in missing:
                        links[key].append((ref(snapshot, index), raw))
                except (KeyError, TypeError, ValueError, ArithmeticError):
                    continue
        recovered = [item[0] for key in missing for item in links[key]]
    detail = {i: item for i, r in enumerate(records, 1) if (item := native_detail(r))}
    pid_peers = defaultdict(lambda: defaultdict(list))
    for line, item in detail.items():
        if item["peer"]:
            pid_peers[item["pid"]][item["peer"]].append(line)
    http_verified = {}
    for record in records:
        data = record.get("data", {})
        if data.get("event_type") != "alert":
            continue
        key = sensor_key(data)
        match = links[key]
        http = data.get("http", {})
        url = http.get("url", "")
        if (run["scenario"] == "http_get_beaconing" and len(match) == 1 and data["src_ip"] == run["target"]
                and data["dest_ip"] == run["attacker"] and start <= key[1] <= end and http.get("http_method") == "GET"
                and url.split("?")[0] == "/pixel.gif"):
            related = [line for line, transaction in transactions[key[0], key[3]]
                       if transaction.get("url") == url and transaction.get("http_method") == "GET"]
            if len(related) == 1:
                http_verified[key] = related[0]
    http_repeated = len({key[0] for key in http_verified}) >= 3
    run_report = {"id": rows.name, "scenario": run["scenario"], "rows": len(records), "sensor_counts": counts,
                  "distinct_tcp_ports_in_episode": len(ports), "scan_witness_references": list(ports.values())[:12],
                  "verified_http_transactions": len(http_verified), "recovered_snapshot_links": recovered,
                  "episode_clock": [run["start_utc"], run["end_utc"]]}
    output = []
    for i, r in enumerate(records, 1):
        data = r.get("data", {})
        references = [ref(mgr, i), ref(rows / "run.json"), ref(rows / "ground_truth.csv", 2)]
        source_at, event = None, "unresolved"
        group = f"{rows.name}:{i}"
        statuses = {p: outcome("insufficient_evidence", "source action cannot be verified from archived records") for p in POLICIES}
        if i in detail:
            native = detail[i]
            source_at, event = native["time"], native["kind"]
            peers = pid_peers[native["pid"]]
            peer = native["peer"] or (next(iter(peers)) if len(peers) == 1 else None)
            group = f"{rows.name}:ssh:{source_at}:{native['pid']}:{native['body']}" if source_at else group
            statuses["annotation"] = outcome("verified_out_of_taxonomy", "embedded original sshd/PAM message verifies authentication or lifecycle, absent from frozen event taxonomy")
            if native["peer"] is None and peer:
                references.append(ref(mgr, peers[peer][0]))
            if (event in ("ssh_password_failure", "ssh_pam_auth_failure", "ssh_auth_failure_limit")
                    and run["scenario"] == "brute_force_ssh" and source_at and start <= source_at <= end
                    and peer == run["attacker"] and r.get("agent", {}).get("ip") == run["target"]):
                statuses["interval"] = outcome("verified_in_taxonomy", "observed failed SSH attempt from the declared peer in the lab online cracking phase", "credential_activity")
            else:
                statuses["interval"] = outcome("ambiguous", "observed SSH action cannot establish the declared credential phase at this alert; check source clock, episode boundaries or follow-up session")
        elif data.get("event_type") == "alert":
            key = sensor_key(data)
            source_at = key[1]
            standalone = links[key]
            references += [x[0] for x in standalone]
            if standalone:
                group = f"{rows.name}:eve:{key!r}"
                if (rows.name.startswith(("R101_", "R102_")) and len(standalone) == 1 and len(ports) >= 10
                        and data["proto"] == "TCP" and data["src_ip"] == run["attacker"] and data["dest_ip"] == run["target"]
                        and data.get("dest_port") and start <= source_at <= end):
                    event = "tcp_port_service_reconnaissance"
                    references += run_report["scan_witness_references"][:2]
                    statuses = {p: outcome("verified_in_taxonomy", "exact EVE alert plus same-pair TCP destination port fan-out during documented scan",
                                           "network_service_recon" if p == "interval" else "service_scan") for p in POLICIES}
                elif key in http_verified and http_repeated:
                    event = "repeated_lab_http_get"
                    references.append(http_verified[key])
                    statuses = {p: outcome("verified_out_of_taxonomy", "run-aligned repeated lab HTTP exchanges with standalone transaction evidence; the observed call is outside the frozen categories") for p in POLICIES}
                else:
                    event = "tls_exchange" if data.get("tls") else "sensor_flow_action"
                    reason = "encrypted TLS metadata cannot verify application action" if data.get("tls") else "sensor match verifies traffic but the per-alert scenario action remains ambiguous"
                    statuses = {p: outcome("ambiguous", reason) for p in POLICIES}
        output.append({"alert_id": str(r["id"]), "run_id": rows.name, "scenario": run["scenario"], "arrival_seq": i,
                       "manager_utc": timestamp(r["timestamp"]).isoformat(), "source_utc": source_at.isoformat() if source_at else None,
                       "observed_event": event, "evidence_reference": references,
                       "actor_review": "pending_operator_review",
                       "source_event_group": sha256(group.encode()).hexdigest(), "policies": statuses})
    return run_report, output


def freeze(output):
    output.mkdir(parents=True, exist_ok=False)
    files = inventory()
    runs, evidence, pins = [], [], {}
    raw_dirs = sorted(p for p in RAW.iterdir() if p.is_dir() and re.fullmatch(r"R[1-4]0[1-5]_.+", p.name))
    require(len(raw_dirs) == 20, "expected 20 historical runs")
    for run in raw_dirs:
        declared = dict((name, sha) for sha, name in (line.split(None, 1) for line in (run / "SHA256SUMS").read_text().splitlines()))
        require(set(declared) == {"run.json", "ground_truth.csv", "alerts.json", "eve.json"}, "incomplete raw manifest")
        for name, sha in declared.items():
            require(digest(run / name) == sha, f"raw source mismatch: {run.name}/{name}")
            pins[ref(run / name)] = sha
        metadata = load(run / "run.json")
        with (run / "ground_truth.csv").open() as f:
            episode, = csv.DictReader(f)
        require(all(episode[key] == metadata[key] for key in ("run_id", "scenario", "start_utc", "end_utc")), "episode metadata mismatch")
        item, rows = adjudicate(metadata, run)
        script_id = run.name[1:4]
        item["related_script_candidates"] = [i["path"] for i in files if i["category"] == "historical_script_or_helper"
                                             and re.search(rf"r{script_id}(?:\.|_)", i["path"], re.I)]
        item["execution_evidence_reference_declared"] = episode.get("evidence")
        item["execution_evidence_present"] = [i["path"] for i in files
                                              if episode.get("evidence") and Path(i["path"]).name == episode["evidence"]]
        item["independent_terminal_or_host_execution_log_located"] = False
        runs.append(item)
        evidence.extend(rows)
    require(len(evidence) == 934 and len({row["alert_id"] for row in evidence}) == 934, "unexpected historical cohort")
    taxonomy = load(TAXONOMY_PATH)["policies"]
    for policy in POLICIES:
        items = []
        for item in evidence:
            label = item["policies"][policy]
            require(label["label_status"] in STATUS and (not label["ground_truth_label"] or
                    label["ground_truth_label"] in taxonomy[policy]["groups"]), "label outside frozen taxonomy")
            items.append({k: item[k] for k in ("alert_id", "run_id", "scenario", "arrival_seq", "observed_event", "actor_review",
                                              "source_event_group")} | label | {"evidence_reference": " | ".join(item["evidence_reference"])})
        csvfile(output / f"ground_truth_{policy}.csv", items)
    doc(output / "ground_truth_evidence.json", {"scope": "20 retrospective local captures", "rulebook": RULEBOOK,
                                               "inventory": files, "runs": runs, "rows": evidence,
                                               "taxonomy": taxonomy, "raw_source_sha256": pins})
    names = ("ground_truth_interval.csv", "ground_truth_annotation.csv", "ground_truth_evidence.json")
    doc(output / "ground_truth_lock.json", {"locked_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "source only; no prediction loaded during label build", "taxonomy_config_sha256": digest(TAXONOMY_PATH),
        "implementation_sha256": digest(Path(__file__)), "files": {name: digest(output / name) for name in names}})


def ratio(n, d):
    return n / d if d else None


def label(pred, policy):
    return pred["predicted_phase_group" if policy == "interval" else "predicted_annotation_category"] or BRANCH


def metrics(items, taxonomy):
    valid = [row for row in items if row["label_status"] in STATUS[:3]]
    closed = [row for row in valid if row["label_status"] == STATUS[0]]
    reject = [row for row in valid if row["label_status"] in STATUS[1:3]]
    accepted = [row for row in closed if row["prediction"] != BRANCH]
    pairs = Counter((row["ground_truth_label"], row["prediction"]) for row in closed)
    open_pairs = Counter((row["ground_truth_label"] or row["label_status"], row["prediction"]) for row in valid)
    per_class = {}
    for name in taxonomy:
        tp = pairs[name, name]
        support = sum(v for (actual, pred), v in pairs.items() if actual == name)
        predicted = sum(v for (actual, pred), v in pairs.items() if pred == name)
        per_class[name] = {"support": support, "predicted": predicted, "true_positive": tp,
                           "precision": ratio(tp, predicted), "recall": ratio(tp, support),
                           "f1": ratio(2 * tp, support + predicted)}
    active = [x for x in per_class.values() if x["support"] > 0]
    correct = sum(row["ground_truth_label"] == row["prediction"] for row in closed)
    return {"rows": len(items), "processed": sum(row["processed"] for row in items),
            "processing_coverage": ratio(sum(row["processed"] for row in items), len(items)),
            "status_counts": {s: sum(row["label_status"] == s for row in items) for s in STATUS},
            "ground_truth_coverage": ratio(len(valid), len(items)), "closed_label_coverage": ratio(len(closed), len(items)),
            "accepted": sum(row["prediction"] != BRANCH for row in items),
            "accepted_coverage": ratio(sum(row["prediction"] != BRANCH for row in items), len(items)),
            "closed": {"support": len(closed), "accepted": len(accepted), "accepted_coverage": ratio(len(accepted), len(closed)),
                       "correct": correct, "accuracy_abstentions_wrong": ratio(correct, len(closed)),
                       "accuracy_given_accepted": ratio(correct, len(accepted)),
                       "micro_precision": ratio(correct, len(accepted)), "micro_recall": ratio(correct, len(closed)),
                       "macro_f1_observed_truth_classes": ratio(sum(x["f1"] for x in active), len(active)),
                       "macro_f1_full_taxonomy": ratio(sum(x["f1"] or 0 for x in per_class.values()), len(taxonomy)),
                       "macro_f1_full_taxonomy_convention": "Absent classes contribute zero; not a performance estimate for absent classes.",
                       "per_class": per_class},
            "conditional_accepted": {"support": len(accepted), "accuracy": ratio(correct, len(accepted))},
            "rejection": {key: {"support": len(cohort), "abstained": sum(row["prediction"] == BRANCH for row in cohort),
                                "ratio": ratio(sum(row["prediction"] == BRANCH for row in cohort), len(cohort))}
                          for key in STATUS[1:3] for cohort in [[row for row in reject if row["label_status"] == key]]},
            "open_set": {"support": len(valid), "correct_class_or_rejection": correct + sum(r["prediction"] == BRANCH for r in reject),
                         "accuracy": ratio(correct + sum(r["prediction"] == BRANCH for r in reject), len(valid))},
            "by_truth_status": {s: dict(Counter(row["prediction"] for row in items if row["label_status"] == s)) for s in STATUS},
            "confusion_closed": {a: {b: pairs[a, b] for b in (*taxonomy, BRANCH)} for a in taxonomy},
            "confusion_open": {a: {b: open_pairs[a, b] for b in (*taxonomy, BRANCH)} for a in (*taxonomy, *STATUS[1:3])}}


def deduplicated(rows):
    combined = {}
    for row in rows:
        combined.setdefault(row["source_event_group"], row)
    return list(combined.values())


def assert_lock(output):
    lock = load(output / "ground_truth_lock.json")
    require(lock["implementation_sha256"] == digest(Path(__file__))
            and lock["taxonomy_config_sha256"] == digest(TAXONOMY_PATH), "frozen ground-truth implementation changed")
    for name, sha in lock["files"].items():
        require(digest(output / name) == sha, f"ground truth changed after lock: {name}")
    pack = load(output / "ground_truth_evidence.json")
    for name, sha in pack["raw_source_sha256"].items():
        require(digest(REPO / name) == sha, f"raw inputs changed after lock: {name}")
    return pack


def compare_saved(archive, predictions):
    saved = {(row["partition"], row["arrival_seq"]): row
             for line in archive.read_bytes().splitlines() for row in [json.loads(line)]}
    require(saved.keys() == predictions.keys(), f"old replay keys differ: {archive.name}")
    cols = ("class_scores", "dedup_key", "score_status", "model_version", "source_kind", "confidence_status")
    require(all(all(row[c] == saved[key][c] for c in cols) for key, row in predictions.items()),
            f"stored replay differs: {archive.name}")
    return {"rows": len(saved), "sha256": digest(archive), "fields": cols}


def evaluate(output):
    pack = assert_lock(output)
    from siem_ml.artifacts import load as bundle_load
    from siem_ml.prediction import Predictor, records
    from threadpoolctl import threadpool_limits

    truth = {(r["run_id"], r["arrival_seq"]): r for r in pack["rows"]}
    report = {"scope": pack["scope"], "prospective": False, "adjudication": "retrospective, operator review pending",
              "ground_truth_lock_sha256": digest(output / "ground_truth_lock.json"),
              "denominators": {"closed": STATUS[0], "open_set": list(STATUS[:3]),
                               "unresolved": list(STATUS[3:]), "macro_main": "classes with observed verified in-taxonomy support",
                               "accepted": "label at frozen validation threshold", "abstention": "counts as incorrect for closed accuracy"},
              "policies": {}}
    baselines, per_predictions = [], []
    for policy in POLICIES:
        root = ARTIFACTS / f"{policy}-002"
        selection = load(root / "selection.json")
        p = report["policies"][policy] = {"models": {}, "comparison": {}, "by_run": {}}
        per_model = {}
        for name, candidate in (("winner", selection["winner"]), ("rule_only", "rule_only")):
            folder = root / candidate
            require(digest(folder / "SHA256.json") == selection["bundle_manifest_sha256"][candidate],
                    "bundle is not pinned in frozen selection")
            bundle = bundle_load(folder, trusted=True)
            model, _, _, metadata = bundle
            require(getattr(model, "n_jobs", 1) in (1, None), "only one worker permitted")
            tax = metadata["taxonomy"]
            require(set(tax) == set(pack["taxonomy"][policy]["groups"]) and metadata["taxonomy_version"] ==
                    pack["taxonomy"][policy]["version"], "frozen taxonomy mismatch")
            predictions = {}
            with threadpool_limits(limits=1):
                for run in pack["runs"]:
                    predictor = Predictor(bundle, run["id"])
                    stream = records(RAW / run["id"] / "alerts.json")
                    while chunk := list(islice(stream, 128)):
                        for row in predictor.predict(chunk):
                            predictions[run["id"], row["arrival_seq"]] = row
            require(predictions.keys() == truth.keys(), "prediction alignment mismatch")
            archive = (WORK / "base-ai-test.9TQEj8mp" / f"existing.{policy}.jsonl") if name == "winner" else (OLD / f"{policy}.rule_only.jsonl")
            parity = compare_saved(archive, predictions) if archive.exists() else None
            items = []
            for key, row in truth.items():
                item = {k: row[k] for k in ("alert_id", "run_id", "scenario", "source_event_group")} | row["policies"][policy]
                pred = predictions[key]
                items.append(item | {"prediction": label(pred, policy), "processed": pred["class_scores"] is not None,
                                      "score_status": pred["score_status"]})
            per_model[name] = items
            per_predictions.extend(row | {"policy": policy, "model": name} for row in items)
            measures = metrics(items, tax)
            p["models"][name] = {"candidate": candidate, "version": metadata["model_version"], "stored_replay_parity": parity,
                                 "threshold": metadata["confidence_threshold"], "bundle_sha256": digest(folder / "SHA256.json"),
                                 "metrics": measures, "source_deduplicated_sensitivity": metrics(deduplicated(items), tax)}
            p["by_run"][name] = {run["id"]: {
                "scenario": run["scenario"], "rows": run["rows"],
                "metrics": {k: v for k, v in metrics([row for row in items if row["run_id"] == run["id"]], tax).items()
                            if k in ("rows", "accepted", "status_counts", "closed", "rejection")}}
                for run in pack["runs"]}
            for mode in ("closed", "open"):
                matrix = measures[f"confusion_{mode}"]
                csvfile(output / f"confusion_{policy}_{name}_{mode}.csv",
                        [{"truth": actual} | values for actual, values in matrix.items()])
            baselines.append({"policy": policy, "model": name, "candidate": candidate,
                              "processed": measures["processed"], "rows": measures["rows"], "accepted_total": measures["accepted"],
                              "closed_n": measures["closed"]["support"], "closed_correct": measures["closed"]["correct"],
                              "closed_accuracy": measures["closed"]["accuracy_abstentions_wrong"],
                              "closed_accepted_n": measures["closed"]["accepted"],
                              "closed_accuracy_given_accepted": measures["closed"]["accuracy_given_accepted"],
                              "closed_macro_f1_observed": measures["closed"]["macro_f1_observed_truth_classes"],
                              "oot_n": measures["rejection"][STATUS[1]]["support"],
                              "oot_rejected": measures["rejection"][STATUS[1]]["abstained"],
                              "open_set_n": measures["open_set"]["support"], "open_accuracy": measures["open_set"]["accuracy"]})
        pairs = Counter()
        for a, b in zip(per_model["winner"], per_model["rule_only"], strict=True):
            require(a["alert_id"] == b["alert_id"], "paired comparison alignment")
            s = a["label_status"]
            if s in STATUS[:3]:
                wanted = a["ground_truth_label"] or BRANCH
                pairs[(s, a["prediction"] == wanted, b["prediction"] == wanted)] += 1
        p["comparison"] = {s: {key: pairs[s, x, y] for key, x, y in (
            ("both_correct", True, True), ("winner_only_correct", True, False), ("rule_only_correct", False, True),
            ("both_incorrect", False, False))} for s in STATUS[:3]}
    csvfile(output / "baseline_comparison.csv", baselines)
    csvfile(output / "paired_predictions.csv", per_predictions)
    doc(output / "evaluation_metrics.json", report)
    slides(output, report)


def slides(output, report):
    groups = (("In-taxonomy accuracy", lambda d: d["closed"]["accuracy_abstentions_wrong"]),
              ("Accepted coverage", lambda d: d["accepted_coverage"]),
              ("Out-of-taxonomy rejection", lambda d: d["rejection"][STATUS[1]]["ratio"]))
    width, height = 1320, 720
    chart = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
             '<rect width="100%" height="100%" fill="#fbfcfe"/>',
             '<g font-family="sans-serif" fill="#142135">',
             '<text x="60" y="78" font-size="39" font-weight="bold">Base AI V1 on 934 historical alerts</text>',
             '<text x="60" y="117" font-size="20">Retrospective source adjudication · winner vs frozen rule-only · alert-level rates</text>']
    deck_rows = []
    for idx, (title, get) in enumerate(groups):
        for j, policy in enumerate(POLICIES):
            y = 180 + idx * 178 + j * 57
            if j == 0:
                chart.append(f'<text x="60" y="{y-18}" font-size="23" font-weight="bold">{escape(title)}</text>')
            chart.append(f'<text x="60" y="{y+16}" font-size="17">{policy.title()}</text>')
            for k, (model, color) in enumerate((("winner", "#1e5391"), ("rule_only", "#63778f"))):
                data = report["policies"][policy]["models"][model]["metrics"]
                score = get(data)
                text = f"{score:.1%}" if score is not None else "n/a"
                x = 230 + k * 525
                chart.append(f'<rect x="{x}" y="{y}" width="400" height="20" rx="3" fill="#e8edf3"/>')
                if score:
                    chart.append(f'<rect x="{x}" y="{y}" width="{400*score:.2f}" height="20" rx="3" fill="{color}"/>')
                chart.append(f'<text x="{x+410}" y="{y+16}" font-size="16">{text}</text>')
                n = {"In-taxonomy accuracy": data["closed"]["support"], "Accepted coverage": data["rows"],
                     "Out-of-taxonomy rejection": data["rejection"][STATUS[1]]["support"]}[title]
                deck_rows.append({"metric": title, "policy": policy, "model": model, "denominator": n, "value": score})
    chart += ['<text x="230" y="677" font-size="17" fill="#1e5391">Frozen winner</text>',
              '<text x="755" y="677" font-size="17" fill="#63778f">Frozen rule-only baseline</text>', '</g></svg>']
    with (output / "slide_comparison.svg").open("x") as f:
        f.write("\n".join(chart) + "\n")
    csvfile(output / "slide_metrics.csv", deck_rows)


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("stage", choices=("freeze", "evaluate"))
    arg.add_argument("--output", type=Path, required=True)
    args = arg.parse_args()
    actions = {"freeze": freeze, "evaluate": evaluate}
    try:
        actions[args.stage](args.output.resolve())
    except (OSError, ValueError, KeyError) as error:
        arg.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

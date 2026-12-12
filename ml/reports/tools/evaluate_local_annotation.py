"""Lock retrospective Annotation ground truth, then replay the two frozen V1 bundles."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

from threadpoolctl import threadpool_limits

from diagnose_interval_v1 import CACHE, OUT, PUBLIC, TRUTH, art_svg, read, require, table, write
from evaluate_fresh_v1 import EARLY_FRESH, EVE, EVIDENCE, NATIVE, capture
from evaluate_interval_demo import FRESH
import evaluate_interval_v2_acquisitions as v2
from evaluate_retrospective_v1 import (ARTIFACTS, BRANCH, RAW, STATUS, TAXONOMY_PATH, adjudicate,
                                      digest, metrics, ref)
import interval_web_fixture as web
from siem_ml.alerts import original_clock
from siem_ml.datasets import Cache
from siem_ml.features import HISTORY_FIELDS
from siem_ml.artifacts import load
from siem_ml.prediction import Predictor

ART = ARTIFACTS / "annotation-002"
V2_PRIOR = OUT / "interval-v2-acquisitions-20261209"
EPISODE = "v1-web-20261209T123747-41bda411"
IN, OOT, BENIGN, AMBIGUOUS, MISSING = STATUS
TAXONOMY = ("dirb", "wpscan", "service_scan", "escalated_sudo_command")
COUNTS = {"historical": 934, "archived": 21, "v2": 1295, "web_fixture": 13}
SSH = re.compile(r"sshd\[\d+\]: (?:Accepted (?:publickey|password) |Failed |pam_unix\(sshd:session\): session (?:opened|closed))")


def csv_rows(path):
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def raw_rows(path):
    with path.open("rb") as f:
        return [json.loads(line) for line in f]


def files_lock(directory, lock):
    for name, sha in lock["files"].items():
        require(digest(directory / name) == sha, f"Invalid prior lock for {name}")


def original_examples():
    split = read(ART / "random_forest/split_manifest.json")
    manifest = CACHE / "manifest.json"
    require(digest(manifest) == split["cache_manifest_sha256"], "Unexpected frozen AIT cache")
    cache = Cache(CACHE)
    dataset = cache.info["dataset"]
    require(cache.info["sha256"] == split["cache_sha256"] and
            dataset == read(ART / "random_forest/dataset_manifest.json"), "Pinned public manifests differ")
    counts = defaultdict(Counter)
    examples = []
    label_codes = {label: cache.vocab["annotation"].tolist().index(label) for label in (*TAXONOMY, "-")}
    for scenario in cache.info["scenarios"]:
        rows = cache.rows(scenario)
        target = {}
        for label in TAXONOMY:
            matches = rows[rows["annotation"] == label_codes[label]]
            counts[label].update(cache.vocab["source"][matches["source"]].tolist())
            if scenario in {"harrison", "shaw", "russellmitchell"}:
                for source in ("native", "suricata_eve"):
                    source_matches = matches[cache.vocab["source"][matches["source"]] == source]
                    target.update({int(r["ordinal"]): label for r in source_matches[:2]})
        if not target:
            continue
        spec = dataset["annotations"]["files"][scenario]
        annotations = PUBLIC / spec["path"]
        source_name = f"ait_ads/{scenario}_wazuh.json"
        raw_hash, label_hash = sha256(), sha256()
        selected = {}
        with annotations.open("rb") as stream:
            for line_no, line in enumerate(stream):
                label_hash.update(line)
                if line_no in target:
                    selected[line_no] = line.decode().strip().split(",")
        require(label_hash.hexdigest() == spec["sha256"], "Original public annotation checksum mismatch")
        with (PUBLIC / source_name).open("rb") as stream:
            for line_no, line in enumerate(stream, 1):
                raw_hash.update(line)
                if line_no not in target:
                    continue
                record = json.loads(line)
                data = record.get("data", {})
                time, _ = original_clock(record, data)
                name = record["rule"]["description"]
                name = name if name.startswith("Suricata: ") else "Wazuh: " + name
                anno = selected[line_no]
                require([str(int(time)), name, record["agent"]["ip"]] == anno[:3] and
                        anno[-1] == target[line_no], "Raw public event and annotation differ")
                body = record.get("full_log", "")
                command = re.search(r"; COMMAND=(\S+)", body)
                examples.append({"scenario": scenario, "event_label": anno[-1], "time_label": anno[-2],
                    "raw_ref": ref(PUBLIC / source_name, line_no), "annotation_ref": ref(annotations, line_no + 1),
                    "rule_id": record["rule"]["id"], "decoder": record.get("decoder", {}).get("name"),
                    "rule_description": name, "method": data.get("protocol"),
                    "http_status": data.get("id") if data.get("url") else None,
                    "path": data.get("url") if anno[-1] in {"dirb", "wpscan"} else None,
                    "http_client_is_WPScan": "WPScan v" in body,
                    "http_legacy_browser_user_agent": "MSIE 6.0" in body,
                    "sudo_target_root": "; USER=root ;" in body, "sudo_command_program": command[1] if command else None,
                    "sudo_session_only": "pam_unix(sudo:session)" in body,
                    "eve_signature_id": data.get("alert", {}).get("signature_id"),
                    "eve_transport": data.get("proto"), "eve_destination_port": data.get("dest_port")})
        require(raw_hash.hexdigest() == dataset["files"][source_name]["sha256"], "Public raw source checksum mismatch")
    return {"counts_after_frozen_canonical_dedup": counts, "original_examples": examples,
            "cache_manifest_sha256": digest(manifest), "original_label_field": "event_label",
            "official_method": "https://www.skopik.at/ait/2024_cset.pdf#page=4"}


def truth(record, cohort, path, n, status, event, reason, references=(), label="", alternate="", context=""):
    return {"cohort": cohort, "run_id": path.parent.name, "arrival_seq": n, "alert_id": str(record["id"]),
            "manager_timestamp": record["timestamp"], "manager_source": str(path), "ground_truth_label": label,
            "label_status": status, "observed_event": event, "operational_context": context,
            "rationale": reason, "evidence_reference": " | ".join(dict.fromkeys((ref(path, n), *references))),
            "review_status": "provisional_pending_operator_review",
            "strict_sensitivity_label_status": alternate or status}


def historical():
    old_lock = read(TRUTH / "ground_truth_lock.json")
    files_lock(TRUTH, old_lock)
    packet = read(TRUTH / "ground_truth_evidence.json")
    for name, sha in packet["raw_source_sha256"].items():
        require(digest(v2.REPO / name) == sha, f"Historical source has drifted: {name}")
    snapshot_pin = read(TRUTH / "supplementary_source_pin.json")
    require(digest(Path(snapshot_pin["snapshot_path"])) == snapshot_pin["snapshot_sha256"], "Historical EVE recovery snapshot drifted")
    old = {(r["run_id"], int(r["arrival_seq"])): r for r in csv_rows(TRUTH / "ground_truth_annotation.csv")}
    items, sources = [], []
    for run in packet["runs"]:
        path = RAW / run["id"] / "alerts.json"
        source = raw_rows(path)
        _, replay = adjudicate(read(path.parent / "run.json"), path.parent)
        for n, (record, review) in enumerate(zip(source, replay, strict=True), 1):
            before = old[run["id"], n]
            fresh_label = review["policies"]["annotation"]
            require(str(record["id"]) == before["alert_id"] == review["alert_id"] and
                    all(before[k] == value for k, value in fresh_label.items()) and
                    before["evidence_reference"] == " | ".join(review["evidence_reference"]),
                    f"Historical Annotation adjudication changed: {run['id']}/{n}")
            items.append(truth(record, "historical", path, n, fresh_label["label_status"],
                               review["observed_event"], fresh_label["rationale"], review["evidence_reference"],
                               label=fresh_label["ground_truth_label"]))
        if source:
            sources.append(path)
    return items, sources, {"old_annotation_sha256": digest(TRUTH / "ground_truth_annotation.csv"),
                            "prior_source_lock_sha256": digest(TRUTH / "ground_truth_lock.json"),
                            "retained_after_re_adjudication": len(items), "supplementary_snapshot_pin": snapshot_pin}


def known_native(record):
    body = record.get("full_log", "")
    if SSH.search(body):
        return OOT, "ssh_authentication_or_session", "Source sshd/PAM proves authentication or session lifecycle; no associated elevated command."
    if re.search(r"sudo\[\d+\]:.*(?:a password is required|not in sudoers|authentication failure)", body):
        return OOT, "sudo_denied", "Embedded sudo source records a denial before command execution."
    fim = record.get("syscheck", {})
    if fim.get("event") in {"added", "modified", "deleted"} and fim.get("path"):
        return OOT, "fim_file_change", "Structured FIM evidence establishes a file change with no actor or command correlation."
    return AMBIGUOUS, "background_event_unresolved", "Source records do not tie this event to a target class or a verified benign activity."


def archived():
    pin_path = FRESH / "truth_freeze.json"
    pin = read(pin_path)
    native_path = EVIDENCE / NATIVE / "alerts.json"
    eve_path = EVIDENCE / EVE / "alerts.json"
    journal = EVIDENCE / "BEN-NATIVE-01" / "sudo-journal.txt"
    raw_eve = EVIDENCE / "BEN-EVE-WARM-01" / "eve.json"
    require(digest(EARLY_FRESH) == pin["ben01_capture_sha256"] and digest(native_path) == pin["native_capture"]["sha256"]
            and digest(eve_path) == pin["warm_capture"]["sha256"] and digest(journal) == pin["saved_sudo_journal_sha256"]
            and digest(raw_eve) == pin["saved_eve_sha256"], "Archived captures do not match evidence pins")
    sudo_logs = journal.read_text().splitlines()
    echo = {v2.wire_key(row): i for i, row in enumerate(raw_rows(raw_eve), 1)}
    inputs = [(EARLY_FRESH, raw_rows(EARLY_FRESH)), (native_path, capture(native_path.parent, NATIVE)[0]),
              (eve_path, capture(eve_path.parent, EVE)[0])]
    archived_truth = FRESH / "event_truth.csv"
    require(digest(archived_truth) == pin["truth_sha256"]["event_truth.csv"], "Archived event evidence changed")
    control = next((i, r) for i, r in enumerate(csv_rows(archived_truth), 2)
                   if r["run"] == NATIVE and r["observed_event"] == "COMMAND=/usr/bin/id")
    items = []
    for path, records in inputs:
        for n, row in enumerate(records, 1):
            status, event, reason = known_native(row)
            references = [ref(pin_path)]
            label = alternate = context = ""
            data = row.get("data", {})
            body = row.get("full_log", "")
            if path == native_path and str(n) in pin["native_mapping"]:
                link = pin["native_mapping"][str(n)]
                line = link["journal_line"]
                require(row["id"] == link["wazuh_id"] and sudo_logs[line-1] == body, "sudo witness mismatch")
                references += [ref(journal, line), ref(archived_truth, control[0])]
                context = "authorized lab positive control"
                if row["id"] == control[1]["wazuh_id"] and "USER=root ; COMMAND=/usr/bin/id" in body:
                    status, label, alternate = IN, "escalated_sudo_command", BENIGN
                    event, reason = "sudo_command_as_root", "Explicit non-root to root command in a deliberate lab positive control, corroborated by source command and same PID PAM session. Behavior-equivalent positive, operationally benign."
                else:
                    status, event, reason = BENIGN, "sudo_control_session", "Exact journal shows the session of the authorized control. This row covers the session lifecycle."
            elif path == native_path and body in sudo_logs[3:] and "sudo[6111]" in body:
                status, event, reason = BENIGN, "journal_capture_administration", "Archived sudo journal shows routine evidence retrieval and corresponding session from the same PID."
                references.append(ref(journal, sudo_logs.index(body) + 1))
                context = "archived evidence collection"
            elif data.get("event_type") == "alert" and data.get("proto") == "ICMP" and str(data.get("icmp_type")) == "8":
                source_line = echo.get(v2.wire_key(data))
                if source_line or (path == EARLY_FRESH and pin["ben01_live_eve_matches"] == 1):
                    status, event, reason = BENIGN, "authorized_icmp_echo", "Recorded operator ping case with exact saved EVE match or pinned prior exact source match for BEN-01."
                    context = "authorized ping case"
                    if source_line:
                        require(source_line == pin["warm_source_links"][data["timestamp"]]["saved_line"],
                                "Archived ICMP line differs from the previous source witness")
                        references.append(ref(raw_eve, source_line))
            items.append(truth(row, "archived", path, n, status, event, reason, references, label, alternate, context))
    require(sum(r["observed_event"] == "authorized_icmp_echo" for r in items) ==
            len(pin["warm_source_links"]) + pin["ben01_live_eve_matches"], "Missing archived ICMP matches")
    return items, [p for p, _ in inputs], {"source_pin_sha256": digest(pin_path), "sudo_journal_sha256": digest(journal),
                                          "raw_eve_sha256": digest(raw_eve)}


def acquisitions():
    lock = read(V2_PRIOR / "ground_truth_lock.json")
    files_lock(V2_PRIOR, lock)
    evidence = read(V2_PRIOR / "ground_truth_evidence.json")
    retained = defaultdict(dict)
    for row in csv_rows(V2_PRIOR / "ground_truth_v2_acquisitions.csv"):
        retained[row["run_id"]][int(row["arrival_seq"])] = row["alert_id"]
    items, sources, receipts = [], [], {}
    for run, rows in retained.items():
        directory = v2.ROOT / "acquisitions" / run
        path = directory / "alerts.jsonl"
        meta, _, checksums = v2.lc.validate_published(directory)
        audit = evidence["acquisitions"][run]
        manifest_sha = digest(directory / "SHA256SUMS")
        require(checksums == audit["source_sha256"] and manifest_sha == audit["manifest_sha256"],
                f"Finalized acquisition checksum mismatch: {run}")
        records = raw_rows(path)
        require(meta["event_count"] == len(records), "Finalized acquisition count mismatch")
        network, network_evidence = v2.exact_window(run, {k for r in records if (k := v2.network_key(r)) is not None})
        index, details, workload = v2.workload_evidence(directory, manifest_sha)
        receipts[run] = {"manager_manifest_sha256": manifest_sha, "workload": workload, "eve": network_evidence,
                         "manager_alerts": len(records), "retained": len(rows)}
        sources.append(path)
        for n, alert_id in rows.items():
            row = records[n-1]
            require(alert_id == row["id"], f"Acquisition roster mismatch: {run}/{n}")
            # Reuse correspondence proof for routine workload events. No Interval labels are read into this policy.
            _, proof, refs = v2.classify(directory, n, row, index, details, network)
            context = ""
            if proof in {"authorized_ssh_lifecycle", "authorized_ssh_success",
                         "scripted_fim_operation_in_authorized_lab_directory", "scripted_icmp_echo_with_exact_raw_eve"}:
                status, event, reason = BENIGN, proof, "Authorized activity corroborated by the completed workload timeline and matching source event."
                context = "declared routine lab workload"
            elif proof == "observed_APT_HTTP_package_fetch_with_sensor_and_service_window_evidence":
                status, event, reason = OOT, "apt_package_fetch", "Exact EVE HTTP transaction and observed package retrieval window establish APT activity, outside the four categories. Authorization was not independently established."
            else:
                status, event, reason = known_native(row)
            items.append(truth(row, "v2", path, n, status, event, reason, refs, context=context))
    return items, sources, {"cohort_roster_lock_sha256": digest(V2_PRIOR / "ground_truth_lock.json"),
                            "finalized_acquisitions": receipts}


def fixture():
    directory = web.ROOT / "acquisitions" / EPISODE
    path = directory / "alerts.jsonl"
    meta, _, _ = web.lc.validate_published(directory)
    evidence = web.ROOT / "manifests" / f"{EPISODE}.evidence"
    receipt_path = evidence / "receipt.json"
    receipt = read(receipt_path)
    execution_path, access_path, eve_path = (evidence / n for n in
                                             ("execution.json", "fixture-http.jsonl", "eve-fixture.jsonl"))
    require(receipt["episode_id"] == meta["acquisition_id"] == EPISODE and
            digest(directory / "SHA256SUMS") == receipt["manager_manifest_sha256"] and
            all(digest(evidence / name) == sha for name, sha in receipt["files_sha256"].items()),
            "Web fixture receipt drifted")
    execution = read(execution_path)
    require(digest(execution_path) == receipt["files_sha256"]["execution.json"] and
            web.lc.checksum(web.lc.json_bytes(execution)) == receipt["execution_sha256"] and
            execution["status"] == "completed", "Web fixture execution mismatch")
    proof = web.verify_requests(execution, raw_rows(access_path))
    require(len(proof) == receipt["correlated_fixture_requests"] == 6, "Web fixture proof is incomplete")
    eve = {}
    for i, row in enumerate(raw_rows(eve_path), 1):
        web.index_eve(eve, i, row)
    items = []
    for n, row in enumerate(raw_rows(path), 1):
        data = row.get("data", {})
        status, event, reason = known_native(row)
        refs = [ref(receipt_path)]
        context = ""
        alternate = ""
        if data.get("event_type") == "alert":
            wire = eve.get(("alert", web.demo.wire(data)), [])
            tx = eve.get(("http", web.http_transaction_key(data)), [])
            http = data.get("http", {})
            client_port = data.get("dest_port") if data.get("dest_ip") == web.demo.CLIENT else data.get("src_port")
            matched = proof.get((int(client_port), http.get("url"))) if client_port is not None else None
            if len(wire) == len(tx) == 1 and matched:
                server_line, request_line, seen, _ = matched
                require(str(http["status"]) == str(seen["status"]) and http["http_method"] == seen["method"] and
                        abs((web.lc.clock(data["timestamp"]) - web.lc.clock(seen["utc"])).total_seconds()) <= 5,
                        "Fixture HTTP source identity mismatch")
                refs.extend((ref(eve_path, wire[0]), ref(eve_path, tx[0]), ref(access_path, server_line),
                             ref(execution_path) + f"#timeline:{request_line}"))
                context = "authorized fixture"
                if seen["path"] == "/":
                    status, event, reason = BENIGN, "fixture_home_page", "The root GET was the documented baseline and matches the actual client and server transaction."
                else:
                    status, event, alternate = OOT, "fixture_fixed_route_check", AMBIGUOUS
                    reason = ("Observed one GET of a predefined fixture-owned route, with exact client/server/transaction evidence. "
                              "The sealed workload used the fixed route list and contains no wordlist-based directory enumeration or WordPress scanner. "
                              "The response banner is shared with the benign root request.")
            else:
                status, event, reason = AMBIGUOUS, "fixture_sensor_unresolved", "EVE alert could not be uniquely joined to the executed HTTP request."
        items.append(truth(row, "web_fixture", path, n, status, event, reason, refs, alternate=alternate, context=context))
    require(len(items) == receipt["alert_count"], "Unexpected fixture Manager count")
    return items, [path], {"receipt_sha256": digest(receipt_path), "evidence_files": receipt["files_sha256"]}


def freeze(out):
    require(not out.exists(), f"Output exists: {out}")
    config = read(TAXONOMY_PATH)["policies"]["annotation"]
    require(tuple(config["groups"]) == TAXONOMY, "Annotation taxonomy differs")
    public = original_examples()
    evidence = {"public": public, "taxonomy": TAXONOMY, "taxonomy_policy": config,
                "source_rule": "Ground truth uses raw event and corroboration independently of model outputs and Interval labels.",
                "strict_sensitivity_rule": "Treat the known benign lab sudo control as benign, and leave the five fixed-route checks unresolved.",
                "cohorts": {}}
    rows, source_pins = [], {}
    for loader in (historical, archived, acquisitions, fixture):
        cohort_rows, sources, notes = loader()
        cohort = cohort_rows[0]["cohort"]
        require(len(cohort_rows) == COUNTS[cohort], f"Unexpected count for {cohort}")
        evidence["cohorts"][cohort] = notes
        source_pins.update({str(path): digest(path) for path in sources})
        rows.extend(cohort_rows)
    require(len({r["alert_id"] for r in rows}) == len(rows) == 2263, "Duplicate or missing cohort alert")
    require(all((r["ground_truth_label"] in TAXONOMY) if r["label_status"] == IN else not r["ground_truth_label"]
                for r in rows), "Unexpected ground truth taxonomy")
    out.mkdir(parents=True)
    table(out / "ground_truth_annotation.csv", rows)
    queue = [r for r in rows if r["label_status"] in (AMBIGUOUS, MISSING) or
             r["strict_sensitivity_label_status"] != r["label_status"]]
    table(out / "operator_review_queue.csv", queue)
    write(out / "ground_truth_evidence.json", evidence | {"source_sha256": source_pins})
    files = ("ground_truth_annotation.csv", "ground_truth_evidence.json", "operator_review_queue.csv")
    write(out / "ground_truth_lock.json", {"locked_at_utc": datetime.now(timezone.utc).isoformat(),
          "mode": "source only; no prediction files or model bundles loaded", "implementation_sha256": digest(Path(__file__)),
          "taxonomy_config_sha256": digest(TAXONOMY_PATH), "files": {name: digest(out / name) for name in files}})


def score(out):
    lock = read(out / "ground_truth_lock.json")
    files_lock(out, lock)
    require(lock["implementation_sha256"] == digest(Path(__file__)) and
            lock["taxonomy_config_sha256"] == digest(TAXONOMY_PATH), "Frozen ground truth implementation changed")
    evidence = read(out / "ground_truth_evidence.json")
    by_file = defaultdict(dict)
    for row in csv_rows(out / "ground_truth_annotation.csv"):
        by_file[row["manager_source"]][int(row["arrival_seq"])] = row
    require(set(by_file) == set(evidence["source_sha256"]), "Lock and truth CSV reference different Manager sources")
    for path, sha in evidence["source_sha256"].items():
        require(digest(Path(path)) == sha, f"Manager source drifted: {path}")
    selection = read(ART / "selection.json")
    require(selection["winner"] == "random_forest" and selection["target_kind"] == "annotation", "Wrong release")
    full, histories, results, summary, per_class = {}, {}, [], [], []
    for variant in ("random_forest", "rule_only"):
        directory = ART / variant
        require(digest(directory / "SHA256.json") == selection["bundle_manifest_sha256"][variant], "Bundle checksum mismatch")
        bundle = load(directory, trusted=True)
        meta = bundle[3]
        require(meta["target_kind"] == "annotation" and tuple(meta["taxonomy"]) == TAXONOMY and
                meta["confidence_threshold"] == .50 and meta["label_policy"] == evidence["taxonomy_policy"],
                "Bundle has wrong taxonomy or threshold")
        history_features=set(HISTORY_FIELDS).intersection(bundle[2].columns)
        require(history_features == (set(HISTORY_FIELDS) if variant == "random_forest" else set()),
                "Bundle has unexpected history feature contract")
        histories[variant] = {"contract": bundle[2].snapshot(), "settings": meta["history"],
                              "model_version": meta["model_version"], "bundle_sha256": digest(directory / "SHA256.json"),
                              "per_capture": {}}
        selected = []
        for path, target in by_file.items():
            path = Path(path)
            predictor = Predictor(bundle, path.parent.name)
            # Preserve source arrival order and feed the full capture into frozen state.
            # Roster exclusions, if present, exclude scoring rows only from the metrics.
            records = raw_rows(path)
            for offset in range(0, len(records), 128):
                batch = records[offset:offset+128]
                for n, (raw, pred) in enumerate(zip(batch, predictor.predict(batch), strict=True), offset+1):
                    require(pred["arrival_seq"] == n, "History arrival ordinal mismatch")
                    if n not in target:
                        continue
                    row = target[n]
                    require(row["alert_id"] == str(raw["id"]), "Prediction alignment mismatch")
                    probabilities = pred["class_scores"] or {}
                    selected.append(row | {"model": variant, "prediction": pred["predicted_annotation_category"] or BRANCH,
                        "processed": bool(probabilities), "score_status": pred["score_status"],
                        "confidence_status": pred["confidence_status"], "top1": max(probabilities, key=probabilities.get)
                        if probabilities else "", "confidence_top1": max(probabilities.values()) if probabilities else None,
                        "source_kind": pred.get("source_kind"), "canonical_id": pred.get("dedup_key"),
                        **{f"p_{c}": probabilities.get(c) for c in TAXONOMY}})
            histories[variant]["per_capture"][path.parent.name] = {"input_rows": len(records),
                "scored_cohort_rows": len(target), "history_stats": dict(predictor.history.stats)}
        require(len(selected) == 2263 and all(r["processed"] for r in selected), "Expected all 2,263 alerts to be scored")
        results.extend(selected)
        cohorts = {key: [r for r in selected if r["cohort"] == key] for key in COUNTS}
        cohorts["combined"] = selected
        cohorts["combined_strict_sensitivity"] = [
            r | {"label_status": r["strict_sensitivity_label_status"],
                 "ground_truth_label": r["ground_truth_label"] if r["strict_sensitivity_label_status"] == IN else ""}
            for r in selected]
        full[variant] = {}
        for key, rows in cohorts.items():
            m = metrics(rows, TAXONOMY)
            full[variant][key] = m
            c, b, o, op = m["closed"], m["rejection"][BENIGN], m["rejection"][OOT], m["open_set"]
            summary.append({"model": variant, "cohort": key, "rows": len(rows), "processed": m["processed"],
                "ground_truth_coverage": m["ground_truth_coverage"], "IN_support": c["support"],
                "IN_correct": c["correct"], "accuracy_IN": c["accuracy_abstentions_wrong"],
                "accepted_IN_accuracy": c["accuracy_given_accepted"], "macro_f1_supported": c["macro_f1_observed_truth_classes"],
                "macro_f1_four_classes": c["macro_f1_full_taxonomy"] if c["support"] else None, "accepted": m["accepted"],
                "accepted_coverage": m["accepted_coverage"], "benign_support": b["support"], "benign_abstained": b["abstained"],
                "benign_rejection": b["ratio"], "OOT_support": o["support"], "OOT_abstained": o["abstained"],
                "OOT_rejection": o["ratio"], "open_set_support": op["support"], "open_set_correct": op["correct_class_or_rejection"],
                "open_set_accuracy": op["accuracy"], "unresolved": m["status_counts"][AMBIGUOUS] + m["status_counts"][MISSING]})
            per_class.extend({"model": variant, "cohort": key, "class": label} | value for label, value in c["per_class"].items())
            table(out / f"confusion_{key}_{variant}.csv", [{"truth": k} | v for k, v in m["confusion_open"].items()])
        table(out / f"confusion_combined_IN_{variant}.csv",
              [{"truth": k} | v for k, v in full[variant]["combined"]["confusion_closed"].items()])
    table(out / "predictions_annotation.csv", results)
    table(out / "baseline_comparison.csv", summary)
    table(out / "per_class_metrics.csv", per_class)
    write(out / "evaluation_metrics.json", {"threshold": .50, "ground_truth_lock_sha256": digest(out / "ground_truth_lock.json"),
                                           "history": histories, "metrics": full})
    plots_and_report(out, summary, full, histories, evidence)


def pct(value):
    return f"{value:.2%}" if value is not None else "N/A"


def plots_and_report(out, summary, full, histories, evidence):
    together = {r["model"]: r for r in summary if r["cohort"] == "combined"}
    variants = {"random_forest": "Random forest", "rule_only": "Rule-only"}
    body = []
    for j, (field, title) in enumerate((("accuracy_IN", "Accuracy IN"), ("macro_f1_supported", "Macro-F1"),
            ("accepted_coverage", "Accepted coverage"), ("benign_rejection", "Benign rejection"),
            ("OOT_rejection", "OOT rejection"), ("open_set_accuracy", "Open-set accuracy"))):
        y = 137 + j * 62
        body.append(f'<text x="45" y="{y+23}" font-size="16">{title}</text>')
        for i, (variant, color) in enumerate(zip(variants, ("#226496", "#a34d31"), strict=True)):
            v = together[variant][field]
            bar_y = y + i * 23
            body.append(f'<rect x="255" y="{bar_y}" width="{690*(v or 0):.2f}" height="16" fill="{color}"/>')
            body.append(f'<text x="970" y="{bar_y+14}" font-size="15">{pct(v)}</text>')
    art_svg(out / "annotation_local_comparison.svg", "Frozen V1 Annotation trên 2.263 alert local",
            "Xanh là Random forest. Nâu là Rule-only. Threshold 0,50. Macro-F1 tính trên lớp có support.", body)

    statuses = full["random_forest"]["combined"]["status_counts"]
    lines = ["# Đánh giá Base AI V1 Annotation trên 2.263 alert local", "",
             "Đây là đánh giá hồi cứu. Ground Truth được xây dựng và khóa bằng SHA-256 ở lệnh riêng trước khi mở hai frozen bundle. "
             "Toàn bộ 2.263 alert có prediction từ từng mô hình. Nhãn vẫn là provisional và cần operator review.", "",
             "## Ground Truth", "",
             "| Cohort | Alert | IN | Benign | OOT | Unresolved |", "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for key in (*COUNTS, "combined"):
        m = full["random_forest"][key]
        s = m["status_counts"]
        lines.append(f"| {key} | {m['rows']} | {s[IN]} | {s[BENIGN]} | {s[OOT]} | {s[AMBIGUOUS]+s[MISSING]} |")
    public = evidence["public"]["counts_after_frozen_canonical_dedup"]
    lines += ["", "AIT-ADS dùng `event_label` từ log gốc hoặc netflow được liên kết. Các dòng raw đại diện đã được đối chiếu với nhãn gốc bằng ordinal, timestamp, detector và observer. "
              "Trong cache đã dedup: " + ", ".join(f"`{k}` {sum(public[k].values()):,}" for k in TAXONOMY) + ". "
              "Hai lớp web dùng chung các rule access log trên thực tế; bằng chứng WPScan, request và provenance nguồn giúp phân biệt. "
              "Các mẫu service scan có alert EVE trên các dịch vụ và một số Native. Các mẫu sudo chính thức gắn với chuỗi thao tác đặc quyền, có cả dòng command và lifecycle khi được nguồn gốc liên kết. "
              "[Phương pháp AIT-ADS, §3.4.2](https://www.skopik.at/ait/2024_cset.pdf#page=4) · [Ground Truth evidence](ground_truth_evidence.json).", "",
              "- 934 alert lịch sử được tái rà từng dòng bằng original source và khớp toàn bộ CSV Annotation cũ. 54 service scan có EVE xác thực theo flow, thời gian, endpoint và scan fan-out. "
              "SSH xác thực và HTTP beacon đã xác minh thuộc OOT. Các bản ghi TLS hoặc scan chưa đủ liên kết vẫn unresolved.",
              "- Trong 21 alert archived, command `sudo /usr/bin/id` được coi là một positive control tương đương hành vi `escalated_sudo_command`, với bản ghi journal, PID/session và đích root. "
              "Context vận hành của control là benign và được lưu riêng. Các dòng mở/đóng session thuộc control không tự mang nhãn command.",
              "- Các alert ping archived được nối bằng flow, endpoint, thời gian, SID và ICMP type/code. Trường cổng ICMP được chuẩn hóa vì Manager điền `0` còn raw EVE để trống.",
              "- V2 dùng đúng roster 1.295 alert đã finalize. Timeline và raw source xác nhận SSH/FIM/ICMP routine đủ bằng chứng; 55 APT HTTP thuộc OOT. "
              "Raw SSH/PAM, sudo bị từ chối và FIM thiếu liên kết vẫn có thể xác định kiểu sự kiện ngoài taxonomy nếu nguồn trực tiếp đủ rõ. Background thiếu liên kết giữ unresolved.",
              "- Web fixture có một trang chủ benign, năm kiểm tra route định trước OOT và bảy control-plane SSH/sudo OOT. "
              "Cả năm kiểm tra route có client/server/transaction evidence. Manifest niêm phong mô tả từng GET đến danh sách route có sẵn, không có từ điển hoặc WordPress scanner; banner Python cũng xuất hiện ở trang chủ. "
              "Do đó không có positive `dirb` hoặc `wpscan` trong fixture.",
              "", "## Frozen replay", "",
              "| Model | Accuracy IN | Macro-F1 lớp có support | Accepted coverage | Benign rejection | OOT rejection | Open-set accuracy |",
              "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for k, name in variants.items():
        r = together[k]
        lines.append(f"| {name} | {r['IN_correct']}/{r['IN_support']} · {pct(r['accuracy_IN'])} | {pct(r['macro_f1_supported'])} | "
                     f"{r['accepted']}/2263 · {pct(r['accepted_coverage'])} | {r['benign_abstained']}/{r['benign_support']} · {pct(r['benign_rejection'])} | "
                     f"{r['OOT_abstained']}/{r['OOT_support']} · {pct(r['OOT_rejection'])} | "
                     f"{r['open_set_correct']}/{r['open_set_support']} · {pct(r['open_set_accuracy'])} |")
    lines += ["", "| Class | Support | Recall Random forest | Recall Rule-only |", "| --- | ---: | ---: | ---: |"]
    for label in TAXONOMY:
        chosen = [full[v]["combined"]["closed"]["per_class"][label] for v in variants]
        lines.append(f"| `{label}` | {chosen[0]['support']} | {pct(chosen[0]['recall'])} | {pct(chosen[1]['recall'])} |")
    late = sum(x["history_stats"].get("late", 0) for x in histories["random_forest"]["per_capture"].values())
    strict = {r["model"]: r for r in summary if r["cohort"] == "combined_strict_sensitivity"}
    lines += ["", "Abstain tính là sai trong accuracy IN. Open-set tính đúng khi phân lớp IN đúng hoặc abstain benign/OOT. "
              f"{statuses[AMBIGUOUS]+statuses[MISSING]} alert unresolved nằm ngoài mẫu số Accuracy IN và open-set, vẫn tính trong processing và accepted coverage. "
              "Macro-F1 chính chỉ lấy lớp có support. Bảng CSV có thêm Macro-F1 cố định bốn lớp, quy ước lớp vắng đóng góp 0.", "",
              f"Giữ nguyên thứ tự arrival của raw Manager, một history state cho mỗi capture, chia key theo observer/source, cửa sổ frozen 60/300 giây. "
              f"Winner xử lý {late} arrival muộn theo guard frozen. Rule-only dùng contract năm feature, không dùng history. "
              "Cả hai dùng ngưỡng 0,50. Không ghi dữ liệu vào capture.", "",
              "Phân tích nhạy đã khóa trước khi replay: coi sudo control là benign và để năm route check unresolved. "
              f"Open-set strict là {pct(strict['random_forest']['open_set_accuracy'])} cho winner và {pct(strict['rule_only']['open_set_accuracy'])} cho baseline. "
              "Các alert hồi cứu chia sẻ episode và lab. Không suy rộng hồi đáp ở lớp có 0 hoặc 1 mẫu.", "",
              "[Ground Truth](ground_truth_annotation.csv) · [Prediction](predictions_annotation.csv) · [Metrics](evaluation_metrics.json) · "
              "[Confusion winner](confusion_combined_random_forest.csv) · [Confusion baseline](confusion_combined_rule_only.csv) · "
              "[Biểu đồ SVG](annotation_local_comparison.svg) · [Queue](operator_review_queue.csv).", ""]
    (out / "BASE_AI_V1_ANNOTATION_LOCAL_GROUND_TRUTH_REPORT.md").write_text("\n".join(lines))
    with (out / "SHA256SUMS").open("x") as checksums:
        for path in sorted(out.iterdir()):
            if path.name != "SHA256SUMS":
                checksums.write(f"{digest(path)}  {path.name}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("freeze", "evaluate"))
    parser.add_argument("--output", type=Path, default=OUT / "annotation-local-ground-truth-20261209")
    args = parser.parse_args()
    with threadpool_limits(limits=1):
        (freeze if args.phase == "freeze" else score)(args.output)


if __name__ == "__main__":
    main()

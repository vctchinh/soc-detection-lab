"""Prepare, freeze, train and independently evaluate the AIT-LDS raw pilot."""
import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
import csv
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import heapq
from itertools import islice
import json
from math import isfinite
import os
from pathlib import Path
import tempfile

import numpy as np
from sklearn.metrics import auc, average_precision_score, precision_recall_curve, roc_auc_score

from .behavior import ALERT, CONTRACTS, DNS, FULL, HTTP, MAX_EVENTS, MAX_KEYS, SCHEMA, vector
from .collection import digest, write_json
from .domain_forest import load_scorer, save_model
from .if_evaluation import percentiles
from .public_reference import CONTRACT, GUARD, PARTITIONS, assets, load, priority_for_line, resources, scan
from .reference import read_config

CONFIG = Path(__file__).resolve().parents[2] / "config"
RAW_ROUTES = (DNS, HTTP)
CANDIDATES = ("context", "context_history")
SELECTION = "covered-unlabeled, outside LDS/ADS envelopes and labeled clocks, plus DNS exact labeled-name exclusion"


@contextmanager
def stage(output):
    output.parent.mkdir(parents=True, exist_ok=True)
    resources(output.parent)
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(prefix=f".{output.name}-", dir=output.parent) as temp:
        target = Path(temp) / "result"
        target.mkdir(mode=0o700)
        yield target
        if output.exists() or output.is_symlink():
            raise FileExistsError(output)
        os.rename(target, output)


def json_line(stream, row):
    stream.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")


def profile(rows, names):
    data = np.array([row["vectors"][names] for row in rows], dtype=np.float32)
    if not len(data):
        return {"distinct_vectors": 0, "variable_columns": [], "ranges": {}}
    lo, hi = data.min(axis=0), data.max(axis=0)
    return {"distinct_vectors": len(np.unique(data, axis=0)),
            "variable_columns": [i for i, (a, b) in enumerate(zip(lo, hi)) if a != b],
            "ranges": [[float(a), float(b)] for a, b in zip(lo, hi)]}


def collect(archive, audit, route, target, config):
    stats, kept = Counter(), []
    sampling = config["sampling"]
    testbed = audit["testbed"]
    for event, values, quality, mode, _, lineage, raw in scan(archive, audit, route, stats, target):
        if mode != "proxy_normal" or quality != "warm":
            continue
        number = stats["proxy_normal:warm"]
        rank = priority_for_line(testbed, lineage, sampling["seed"])
        if len(kept) >= sampling["max_rows_per_reference"] and rank >= -kept[0][0]:
            continue
        row = {"lineage": lineage, "event_epoch": event.event_time,
               "raw_sha256": sha256(raw.rstrip(b"\r\n")).hexdigest(), "peer": event.peer, "target": event.target,
               "vectors": {key: vector(values, route, key) for key in CANDIDATES}}
        item = (-rank, number, row)
        if len(kept) < sampling["max_rows_per_reference"]:
            heapq.heappush(kept, item)
        else:
            heapq.heapreplace(kept, item)
    rows = [item[2] for item in sorted(kept, key=lambda item: item[1])]
    path = target / f"{route}.{PARTITIONS[testbed]}.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=3) as output:
        for row in rows:
            # Peer and target are kept in memory for support/overlap only.
            json_line(output, {key: value for key, value in row.items() if key not in ("peer", "target")})
    hours = Counter(datetime.fromtimestamp(row["event_epoch"], timezone.utc).strftime("%Y-%m-%dT%H:00Z") for row in rows)
    details = {"asset": path.name, "sha256": digest(path), "rows": len(rows), "peers": len({r['peer'] for r in rows}),
               "utc_hour_support": dict(sorted(hours.items())), "counts": dict(stats),
               "features": {candidate: profile(rows, candidate) for candidate in CANDIDATES}}
    return details, ({r["raw_sha256"] for r in rows}, {r["target"] for r in rows if r["target"]})


def gate(route, references, limits, structural, exact_overlap):
    blockers = []
    if exact_overlap:
        blockers.append("exact raw content shared between fit and calibration")
    if min(structural.values()) < 1000:
        blockers.append("fox audit lacks 1000 covered-unlabeled and 1000 attack lines in target family")
    for role, info in references.items():
        hours = sum(rows >= limits["min_rows_per_supported_hour"] for rows in info["utc_hour_support"].values())
        features = info["features"]
        seen = info["counts"]
        warm = seen.get("proxy_normal:warm", 0) / max(seen.get("proxy_normal", 0), 1)
        context_len = len(CONTRACTS[route]["context"])
        checks = (
            (info["rows"] >= limits["min_paired_rows_per_reference"], "paired rows"),
            (info["peers"] >= limits["min_peers_per_reference"], "peer support"),
            (hours >= limits["min_utc_hours_per_reference"], "occupied UTC hours"),
            (warm >= limits["min_history_warm_fraction"], "warm history fraction"),
            (len(features["context"]["variable_columns"]) >= limits["min_variable_columns"], "context variation"),
            (features["context"]["distinct_vectors"] >= limits["min_distinct_vectors"], "context distinct vectors"),
            (sum(i >= context_len for i in features["context_history"]["variable_columns"])
             >= limits["min_history_variable_columns"], "history variation"),
        )
        blockers.extend(f"{role}: insufficient {reason}" for accepted, reason in checks if not accepted)
    return {"status": "BLOCKED" if blockers else "READY", "blockers": blockers}


def prepare(args):
    protocol, config = load(args.protocol), read_config(args.estimator)
    alignment_path = args.audit / "alignment_summary.json"
    alignment = load(alignment_path)
    with stage(args.output) as output:
        groups = {}
        refs, reference_ids, support = defaultdict(dict), defaultdict(dict), defaultdict(dict)
        for testbed, role, filename, audit, hash_value, audit_sha in assets(args.archives, args.audit):
            groups[role] = {"testbed": testbed, "archive": filename.name, "sha256": hash_value,
                            "audit_sha256": audit_sha,
                            "ads_source_sha256": next(row["ads_source_sha256"] for row in alignment["eve_cohorts"]
                                                     if row["testbed"] == testbed),
                            **{key: audit[key] for key in ("simulation_utc", "attack_log_record_range_utc",
                                                           "ads_phase_envelope_utc")},
                            "selected_members": [row["path"] for row in audit["files"]
                                                 if row["family"] in ("http_access", "dns", "eve", "auth")]}
            for route, family in ((DNS, "dns"), (HTTP, "http_access")):
                if role == "evaluation":
                    support[route] = {k: audit["family"][family][k] for k in ("attack_valid", "covered_unlabeled_valid")}
                else:
                    refs[route][role], reference_ids[route][role] = collect(filename, audit, route, output, protocol)
                    print(testbed, route, refs[route][role]["rows"], flush=True)
        domains = {}
        for route, references in refs.items():
            left, right = (reference_ids[route][role] for role in ("fit", "calibration"))
            shared = {"exact_raw": len(left[0] & right[0]), "stable_target_fingerprints": len(left[1] & right[1])}
            domains[route] = {"reference": references, "cross_reference_overlap": shared,
                              "evaluation_audit_support": support[route],
                              "gate": gate(route, references, protocol["gate"], support[route], shared["exact_raw"])}
        domains[ALERT] = {"gate": {"status": "BLOCKED", "blockers": ["no adequately supported adjudicated routine reference or per-alert evaluation evidence"]},
                          "alignment": alignment["eve_cohorts"], "alignment_total": alignment["eve_totals"]}
        domains[FULL] = {"gate": {"status": "BLOCKED", "blockers": ["no covered routine full-EVE cohort"]}}
        domains["wazuh_native_ssh"] = {"gate": {"status": "BLOCKED", "blockers": ["no qualifying routine Wazuh SSH acquisitions under existing gate"]}}
        write_json(output / "feature_contracts.json", {
            "schema": SCHEMA, "routes": CONTRACTS, "history": {"seconds": [60, 300], "max_keys_per_stream": MAX_KEYS,
            "max_events_per_entity": MAX_EVENTS, "features_then_insert": True,
            "state_keys": {"dns": "resolver/member/client", "http": "observer/vhost-log/client",
                           "eve": "sensor/feed/source-IP"}}, "clock": {
                DNS: "dnsmasq_year_utc", HTTP: "apache_access_offset",
                ALERT: "eve.timestamp source parity or wazuh.timestamp Manager replay",
                FULL: "eve.timestamp event time used as availability proxy"}})
        write_json(output / "dataset_manifest.json", {
            "schema": CONTRACT, "partitions": groups, "selection": SELECTION, "guard_seconds": GUARD,
            "feature_contract_sha256": digest(output / "feature_contracts.json"),
            "alignment_summary_sha256": digest(alignment_path), "domains": domains,
            "protocol": protocol, "estimator_config": config,
            "evaluation_access_at_freeze": "inventory and line support from prior audit only",
            "limit": "one testbed per partition; research raw benchmark; no authorization for local alert scoring",
        })


def reference_vectors(root, info, route):
    path = root / info["asset"]
    if path.parent != root or digest(path) != info["sha256"]:
        raise ValueError("reference asset mismatch")
    rows = {candidate: [] for candidate in CANDIDATES}
    seen = set()
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for line in stream:
            doc = json.loads(line)
            key = doc["lineage"]["member"], doc["lineage"]["line"]
            if key in seen or doc["lineage"]["coverage"] != "covered_unlabeled" or len(seen) >= info["rows"]:
                raise ValueError("unexpected reference lineage")
            seen.add(key)
            for candidate, values in doc["vectors"].items():
                if len(values) != len(CONTRACTS[route][candidate]) or not all(isfinite(x) and x >= 0 for x in values):
                    raise ValueError("invalid reference vector")
                rows[candidate].append(values)
    if any(len(values) != info["rows"] for values in rows.values()):
        raise ValueError("reference count mismatch")
    return rows


def train(args):
    manifest_path = args.prepared / "dataset_manifest.json"
    manifest = load(manifest_path)
    parity = load(args.parity)
    if (manifest["schema"] != CONTRACT or
            digest(args.prepared / "feature_contracts.json") != manifest["feature_contract_sha256"]):
        raise ValueError("unknown frozen reference or feature contract mismatch")
    if parity["reference_sha256"] != digest(manifest_path):
        raise ValueError("parity report belongs to a different reference")
    with stage(args.output) as output:
        trained = {}
        for route in RAW_ROUTES:
            domain = manifest["domains"][route]
            if domain["gate"]["status"] != "READY":
                continue
            for role in ("fit", "calibration"):
                proof = parity["results"][route][role]
                if proof["exact_context_and_history"] != proof["witnesses"] or proof["witnesses"] < 16:
                    raise ValueError(f"insufficient pre-fit replay parity for {route}/{role}")
            refs = domain["reference"]
            config = manifest["estimator_config"]
            fit, calibration = (reference_vectors(args.prepared, refs[role], route) for role in ("fit", "calibration"))
            for candidate in CANDIDATES:
                path = output / route / candidate
                save_model(path, route, candidate, config, fit[candidate], calibration[candidate], {
                    "reference_sha256": digest(manifest_path), "feature_contract_sha256": manifest["feature_contract_sha256"],
                    "parity_sha256": digest(args.parity),
                    "fit_testbed": manifest["partitions"]["fit"]["testbed"],
                    "calibration_testbed": manifest["partitions"]["calibration"]["testbed"],
                    "clock_policy": {DNS: "dnsmasq_year_utc", HTTP: "apache_access_offset"}[route],
                    "observation_semantics": "raw", "scope": "research",
                })
                trained.setdefault(route, {})[candidate] = digest(path / "sha256.json")
        write_json(output / "training.json", {"reference_sha256": digest(manifest_path), "trained": trained,
                    "status": "TRAINED" if trained else "BLOCKED"})


def class_metrics(raw, ecdf, truth, settings):
    labels = np.asarray(truth, dtype=bool)
    raw_array, ecdf_array = np.asarray(raw), np.asarray(ecdf)
    order = np.argsort(-raw_array, kind="stable")
    selected = ecdf_array >= settings["ecdf_threshold"]
    negatives = int((~labels).sum())
    positives = int(labels.sum())
    if not negatives or not positives:
        raise ValueError("evaluation requires both attack and proxy-normal support")
    precision, recall, _ = precision_recall_curve(labels, raw)
    metrics = {
        "roc_auc": roc_auc_score(labels, raw), "pr_auc_average_precision": average_precision_score(labels, raw),
        "pr_auc_trapezoid": auc(recall, precision),
        "attack": positives, "proxy_normal": negatives, "attack_prevalence": positives / len(truth),
        "proxy_fpr": int((selected & ~labels).sum()) / negatives,
        "threshold_attack_recall": int((selected & labels).sum()) / positives,
        "ecdf_threshold": settings["ecdf_threshold"], "top_k": {},
    }
    for k in settings["top_k"]:
        count = min(k, len(truth))
        hits = int(labels[order[:count]].sum())
        metrics["top_k"][k] = {"hits": hits, "rows": count, "precision": hits / count, "recall": hits / positives}
    return metrics


def evaluate_route(filename, audit, route, models, settings, output):
    scores = {name: ([], []) for name in models}
    stats, truth, distributions = Counter(), [], []
    rows = (item for item in scan(filename, audit, route, stats, output)
            if item[3] in ("attack", "proxy_normal") and item[2] == "warm")
    scored_path = output / f"{route}.scores.jsonl.gz"
    with gzip.open(scored_path, "wt", encoding="utf-8", compresslevel=3) as score_file:
        while batch := list(islice(rows, settings["batch"])):
            if len(truth) + len(batch) > settings["row_cap"]:
                raise ValueError("evaluation row cap exceeded")
            computed = {name: scorer.score_rows([vector(item[1], route, name) for item in batch])
                        for name, scorer in models.items()}
            for i, (event, _, _, mode, original_truth, lineage, _) in enumerate(batch):
                values = {}
                for name in models:
                    raw, ecdf = computed[name][i]
                    values[name] = {"raw": raw, "ecdf": ecdf}
                    scores[name][0].append(raw)
                    scores[name][1].append(ecdf)
                truth.append(mode == "attack")
                json_line(score_file, {"lineage": lineage, "event_epoch": event.event_time,
                                       "label_row": original_truth, "cohort": mode, "scores": values})
    metrics = {}
    for name, (raw, ecdf) in scores.items():
        metrics[name] = class_metrics(raw, ecdf, truth, settings)
        for cohort, positive in (("attack", True), ("proxy_normal", False)):
            for scale, values in (("raw", raw), ("ecdf", ecdf)):
                selected = [v for v, label in zip(values, truth) if label == positive]
                counts, edges = np.histogram(selected, bins=np.linspace(0, 1, 21))
                distributions.extend({"route": route, "candidate": name, "cohort": cohort, "scale": scale,
                                      "left": x, "right": y, "rows": int(n)}
                                     for x, y, n in zip(edges, edges[1:], counts))
    write_json(output / f"{route}.distribution_summary.json", {
        name: {cls: {scale: percentiles([v for v, labeled in zip(values, truth) if labeled == positive])
                     for scale, values in zip(("raw", "ecdf"), pair)}
               for cls, positive in (("attack", True), ("proxy_normal", False))}
        for name, pair in scores.items()
    })
    in_scope = stats["in_scope"]
    eligible = stats["attack"] + stats["proxy_normal"]
    return ({
        "status": "EVALUATED", "paired_rows": len(truth), "coverage": {
            "scored_of_attack_plus_proxy": len(truth) / eligible,
            "scored_of_all_in_scope": len(truth) / in_scope,
            "attack_scored_of_attack": metrics["context"]["attack"] / stats["attack"],
            "proxy_scored_of_proxy": metrics["context"]["proxy_normal"] / stats["proxy_normal"]},
        "score_asset": {"file": scored_path.name, "sha256": digest(scored_path)}, "counts": dict(stats), "models": metrics,
        "semantics": "attack line annotations vs guarded covered-unlabeled proxy; paired warm rows only",
        "tie_break": "raw score descending, then deterministic logical source, rotation and physical line",
    }, distributions)


def write_metrics_csv(path, routes):
    with path.open("x", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("route", "candidate", "status", "metric", "k", "value"))
        for route, result in routes.items():
            if result["status"] != "EVALUATED":
                writer.writerow((route, "", result["status"], "", "", ""))
                continue
            for name, model in result["models"].items():
                for metric, value in result["coverage"].items():
                    writer.writerow((route, name, result["status"], metric, "", value))
                for metric, value in model.items():
                    if metric == "top_k":
                        for k, measurements in value.items():
                            for measure, number in measurements.items():
                                writer.writerow((route, name, result["status"], measure, k, number))
                    else:
                        writer.writerow((route, name, result["status"], metric, "", value))


def evaluate(args):
    manifest_path = args.prepared / "dataset_manifest.json"
    manifest, training = load(manifest_path), load(args.models / "training.json")
    if training["reference_sha256"] != digest(manifest_path) or not training["trained"]:
        raise ValueError("no trained models for this frozen manifest")
    with stage(args.output) as output:
        groups, distributions = {}, []
        for testbed, role, filename, audit, sha, audit_sha in assets(args.archives, args.audit, only_role="evaluation"):
            entry = manifest["partitions"][role]
            if (testbed, sha, audit_sha) != (entry["testbed"], entry["sha256"], entry["audit_sha256"]):
                raise ValueError("evaluation input drifted from frozen manifest")
            for route in RAW_ROUTES:
                if route not in training["trained"]:
                    stats = Counter()
                    for _ in scan(filename, audit, route, stats, output):
                        pass
                    groups[route] = {"status": "BLOCKED", "prepared_counts": dict(stats)}
                    continue
                models = {}
                for name, checksum in training["trained"][route].items():
                    path = args.models / route / name
                    if digest(path / "sha256.json") != checksum:
                        raise ValueError("trained artifact checksum mismatch")
                    scorer, metadata = load_scorer(path, trust=args.trust_local_artifact)
                    if metadata["reference_sha256"] != training["reference_sha256"] or scorer.route != route or scorer.candidate != name:
                        raise ValueError("trained artifact route or provenance mismatch")
                    models[name] = scorer
                groups[route], histograms = evaluate_route(filename, audit, route, models, manifest["protocol"]["evaluation"], output)
                distributions.extend(histograms)
        write_json(output / "metrics.json", {"holdout": "fox", "reference_sha256": digest(manifest_path), "routes": groups})
        write_metrics_csv(output / "metrics.csv", groups)
        with (output / "score_distributions.csv").open("x", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=("route", "candidate", "cohort", "scale", "left", "right", "rows"))
            writer.writeheader()
            writer.writerows(distributions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for action in (prepare, train, evaluate):
        sub = commands.add_parser(action.__name__)
        sub.set_defaults(action=action)
        sub.add_argument("--output", type=Path, required=True)
        if action in (prepare, evaluate):
            sub.add_argument("--archives", type=Path, required=True)
            sub.add_argument("--audit", type=Path, required=True)
        if action in (train, evaluate):
            sub.add_argument("--prepared", type=Path, required=True)
        if action is prepare:
            sub.add_argument("--protocol", type=Path, default=CONFIG / "public_pilot.json")
            sub.add_argument("--estimator", type=Path, default=CONFIG / "isolation_forest.json")
        if action is evaluate:
            sub.add_argument("--models", type=Path, required=True)
            sub.add_argument("--trust-local-artifact", action="store_true")
        if action is train:
            sub.add_argument("--parity", type=Path, required=True)
    args = parser.parse_args()
    args.action(args)


if __name__ == "__main__":
    main()

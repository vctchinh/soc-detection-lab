"""Evaluate locked models on the previously adjudicated Manager alert cohort."""
from collections import Counter, OrderedDict, defaultdict
import csv
import json
from pathlib import Path
import sys

import numpy as np
from threadpoolctl import threadpool_limits

import semantic as sem
from siem_ml import artifacts
from siem_ml.alerts import adapt, unwrap
from siem_ml.common import digest_file, read_json, write_json
from siem_ml.evaluation import aligned_scores
from siem_ml.features import extract
from siem_ml.prediction import Predictor
from study import ROOT, TEST, Dataset, configure_vendor, load_target, lock_for, reliability, temperature_transform, write_csv

EVIDENCE = ROOT / "ml/outputs/base-ai-v1"
ANNOT = EVIDENCE / "annotation-local-ground-truth-20261209"
INTERVAL_HIST = EVIDENCE / "local-ground-truth-20261209"
INTERVAL_ARCHIVED = EVIDENCE / "interval-local-demo-20261209"
INTERVAL_ACQUISITIONS = EVIDENCE / "interval-v2-acquisitions-20261209"
FIXTURE = EVIDENCE / "web-fixture/v1-web-20261209T123747-41bda411"
IN = "verified_in_taxonomy"
sys.path.append(str(ROOT / "ml/reports/tools"))
from evaluate_retrospective_v1 import BRANCH, metrics  # Same denominators as frozen retrospective.


def csv_rows(path):
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def pinned_csv(directory, filename):
    if (directory / "ground_truth_lock.json").is_file():
        expected = read_json(directory / "ground_truth_lock.json")["files"][filename]
    elif (directory / "checksums.json").is_file():
        expected = read_json(directory / "checksums.json")[filename]
    else:
        files = dict(reversed(line.split(maxsplit=1)) for line in (directory / "SHA256SUMS").read_text().splitlines())
        expected = files[filename]
    path = directory / filename
    if digest_file(path) != expected:
        raise ValueError(f"Ground truth drift: {filename}")
    return path


def setup_cohort():
    annotation = pinned_csv(ANNOT, "ground_truth_annotation.csv")
    interval_paths = {name: pinned_csv(path, filename) for name, path, filename in (
        ("historical", INTERVAL_HIST, "ground_truth_interval.csv"),
        ("archived", INTERVAL_ARCHIVED, "ground_truth_fresh.csv"),
        ("v2", INTERVAL_ACQUISITIONS, "ground_truth_v2_acquisitions.csv"),
        ("web_fixture", FIXTURE, "ground_truth_source_review.csv"))}
    evidence_path = ANNOT / "ground_truth_evidence.json"
    if digest_file(evidence_path) != read_json(ANNOT / "ground_truth_lock.json")["files"][evidence_path.name]:
        raise ValueError("Annotation evidence lock mismatch")
    pins = read_json(evidence_path)["source_sha256"]
    phases = {}
    for cohort, path in interval_paths.items():
        for row in csv_rows(path):
            key = cohort, row["alert_id"]
            if key in phases:
                raise ValueError(f"Duplicate Interval roster row in {cohort}")
            phases[key] = row
    order = defaultdict(dict)
    seen = set()
    raw = {}
    for row in csv_rows(annotation):
        key = row["cohort"], row["alert_id"]
        if key in seen or key not in phases:
            raise ValueError("Policy-specific rosters differ")
        seen.add(key)
        path = row["manager_source"]
        idx = int(row["arrival_seq"])
        phase = phases[key]
        if idx != int(phase.get("arrival_seq") or phase["manager_line"]):
            raise ValueError("Manager ordinal differs between truth policies")
        order[path][idx] = {"cohort": row["cohort"], "run_id": row["run_id"], "alert_id": row["alert_id"],
                            "interval": phase, "annotation": row}
    if seen != phases.keys() or len(seen) != 2263 or set(pins) != order.keys():
        raise ValueError("Locked 2,263-alert local roster differs")
    for path, sha in pins.items():
        source = Path(path)
        if not source.resolve().is_relative_to(ROOT.parent) or digest_file(source) != sha:
            raise ValueError(f"Manager input checksum drift: {path}")
        with source.open("rb") as stream:
            raw[path] = [json.loads(line) for line in stream]
        for n, item in order[path].items():
            if str(raw[path][n-1]["id"]) != item["alert_id"]:
                raise ValueError(f"Manager ID differs from truth in {source.name}:{n}")
    return raw, order, {"truth": {str(path.relative_to(ROOT)): digest_file(path)
                                   for path in (annotation, *interval_paths.values())}, "manager": pins}


class LocalProjector:
    def __init__(self, partition):
        self.partition = partition
        self.history = sem.History()
        self.recent = OrderedDict()
        self.ordinal = 0

    def project(self, records):
        picked = []
        for record in records:
            self.ordinal += 1
            try:
                record = unwrap(record)
                alert = adapt(record, domain="local", partition=self.partition, ordinal=self.ordinal)
            except ValueError:
                continue
            if alert.dedup_key in self.recent:
                continue
            self.recent[alert.dedup_key] = None
            if len(self.recent) > 32768:
                self.recent.popitem(last=False)
            picked.append((self.ordinal, alert, sem.project(record, alert.source, alert.available_at, self.history)))
        return picked


def semantic_alerts(records, partition):
    projector = LocalProjector(partition)
    return projector.project(records), dict(projector.history.stats)


def predict_original(loaded, records, partition):
    predictor = Predictor(loaded, partition)
    output = {}
    for start in range(0, len(records), 128):
        results = predictor.predict(records[start:start+128])
        for item in results:
            if item["class_scores"]:
                output[item["arrival_seq"]] = np.asarray([item["class_scores"][k] for k in loaded[3]["taxonomy"]])
    return output


def predict_semantic(loaded, picked):
    if not picked:
        return {}
    model, prep, contract, meta = loaded
    ids = tuple(k for k in contract.columns if k in sem.IDENTIFIERS)
    rows = np.array([r for _, _, r in picked], dtype=sem.DTYPE)
    columns = sem.text_columns(rows, [k for k in contract.columns if k in sem.COLUMNS])
    if ids:
        columns.update({name: np.asarray(values, dtype=object)
                        for name, values in zip(ids, zip(*(extract(a, None, ids) for _, a, _ in picked)), strict=True)})
    probabilities = aligned_scores(model, prep.transform(contract.transform(columns)), len(meta["taxonomy"]))
    return dict(zip((n for n, _, _ in picked), probabilities, strict=True))


def scoring_rows(records, kind, predictions, classes, threshold, temperature=None):
    results = []
    for ordinal, item in records.items():
        p = predictions.get(ordinal)
        if p is not None and temperature is not None:
            p = temperature_transform(p[None, :], temperature)[0]
        confidence = float(p.max()) if p is not None else None
        top = classes[int(p.argmax())] if p is not None else ""
        prediction = top if confidence is not None and confidence >= threshold else BRANCH
        truth = item[kind]
        results.append({k: item[k] for k in ("cohort", "run_id", "alert_id")} |
                       {"ordinal": ordinal, "label_status": truth["label_status"],
                        "ground_truth_label": truth["ground_truth_label"], "processed": p is not None,
                        "prediction": prediction, "top_1": top, "confidence": confidence,
                        **{f"p_{cl}": float(p[i]) if p is not None else None for i, cl in enumerate(classes)}})
    return results


def local_summary(rows, classes):
    result = metrics(rows, classes)
    labeled = [r for r in rows if r["label_status"] == IN and r["processed"]]
    confidence = np.asarray([r["confidence"] for r in labeled])
    correct = np.asarray([r["top_1"] == r["ground_truth_label"] for r in labeled], dtype=bool)
    result["IN_reliability"], result["IN_ECE"] = reliability(confidence, correct)
    top_correct = Counter(r["ground_truth_label"] for r in labeled if r["top_1"] == r["ground_truth_label"])
    per_class = result["closed"]["per_class"]
    for label in classes:
        n = per_class[label]["support"]
        per_class[label]["top_1_recall"] = top_correct[label] / n if n else None
    return result


def combined_row(kind, name, cohort, threshold, m):
    close = m["closed"]
    return {"target": kind, "model": name, "cohort": cohort, "threshold": threshold, "rows": m["rows"],
            "processed": m["processed"], "accepted_coverage": m["accepted_coverage"],
            "in_support": close["support"], "in_correct": close["correct"],
            "in_accuracy": close["accuracy_abstentions_wrong"], "in_macro_f1": close["macro_f1_observed_truth_classes"],
            "in_ece": m["IN_ECE"], "selective_accuracy": close["accuracy_given_accepted"],
            "benign_support": m["rejection"]["benign"]["support"], "benign_rejection": m["rejection"]["benign"]["ratio"],
            "oot_support": m["rejection"]["verified_out_of_taxonomy"]["support"],
            "oot_rejection": m["rejection"]["verified_out_of_taxonomy"]["ratio"],
            "open_support": m["open_set"]["support"], "open_correct": m["open_set"]["correct_class_or_rejection"],
            "open_accuracy": m["open_set"]["accuracy"]}


def local(out):
    data = Dataset(out, TEST)
    raw, order, pins = setup_cohort()
    projections = {p: semantic_alerts(rows, Path(p).parent.name) for p, rows in raw.items()}
    stats = defaultdict(Counter)
    sizes = Counter()
    for p, (picked, _) in projections.items():
        for n, alert, values in picked:
            if n not in order[p]:
                continue
            key = order[p][n]["cohort"], alert.source
            sizes[key] += 1
            for name, value in zip(sem.COLUMNS, values, strict=True):
                stats[key][name] += int(value != (0 if name in sem.CAT else -1))
            for name, value in zip(sem.IDENTIFIERS, extract(alert, None, sem.IDENTIFIERS), strict=True):
                stats[key][name] += int(value not in {"<missing>", "<not_applicable>"})
    write_json(out / "local_feature_availability.json",
              {"sources": [{"cohort": c, "source": src, "rows": sizes[c, src], "features": dict(v)}
                           for (c, src), v in sorted(stats.items())],
               "history_stats": {p: stat for p, (_, stat) in projections.items()}, "source_pins": pins})
    combined_reports, all_predictions, all_summary = {}, [], []
    for kind in ("annotation", "interval"):
        target = load_target(data, kind)
        lock = lock_for(out, data, target)
        root = out / kind
        if read_json(root / "regression.json")["selection_lock"] != digest_file(root / "selection_lock.json"):
            raise ValueError("Regression release does not match the local candidate")
        names = {"frozen": target.bundle} | {n: root / "bundles" / n for n in lock["bundle_manifests"]}
        threshold = target.metadata["confidence_threshold"]
        reports = {}
        for name, path in names.items():
            bundle = artifacts.load(path, trusted=True)
            original = not any(k in sem.COLUMNS for k in bundle[2].columns)
            preds = {p: predict_original(bundle, rows, Path(p).parent.name) if original else
                     predict_semantic(bundle, projections[p][0]) for p, rows in raw.items()}
            policies = [(name, threshold, None)]
            if name == lock["best_semantic"]:
                alt = bundle[3]["alternate_confidence"]
                policies.extend([(name + "_calibrated_fixed", threshold, alt["refit_temperature"]),
                                 (name + "_calibrated_alternate", alt["alternate_threshold"], alt["refit_temperature"])])
            for label, cutoff, temp in policies:
                rows = [row for p, entries in order.items() for row in scoring_rows(
                    entries, kind, preds[p], target.classes, cutoff, temp)]
                if len(rows) != 2263:
                    raise ValueError("Incomplete retrospective replay")
                all_predictions.extend({"target": kind, "model": label} | r for r in rows)
                reports[label] = {}
                for coh in ("combined", "historical", "archived", "v2", "web_fixture"):
                    items = rows if coh == "combined" else [r for r in rows if r["cohort"] == coh]
                    m = local_summary(items, target.classes)
                    reports[label][coh] = m
                    all_summary.append(combined_row(kind, label, coh, cutoff, m))
        combined_reports[kind] = reports
        print(f"Replayed {kind} on 2,263 locked local alerts", flush=True)
    an = combined_reports["annotation"]["frozen"]["combined"]
    iv = combined_reports["interval"]["frozen"]["combined"]
    if (an["closed"]["support"], an["closed"]["correct"], an["open_set"]["correct_class_or_rejection"]) != (55, 55, 672):
        raise ValueError("Frozen Annotation local checkpoint parity failed")
    if (iv["closed"]["support"], iv["closed"]["correct"]) != (643, 54):
        raise ValueError("Frozen Interval local checkpoint parity failed")
    write_csv(out / "local_predictions.csv", all_predictions)
    write_csv(out / "local_evaluation.csv", all_summary)
    write_json(out / "local_evaluation.json", {"metrics": combined_reports, "source_pins": pins})


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    configure_vendor(directory)
    with threadpool_limits(limits=1):
        local(directory)

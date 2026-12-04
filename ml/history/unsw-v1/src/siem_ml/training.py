"""Planning and explicitly invoked offline training jobs."""
from contextlib import contextmanager
from pathlib import Path
import resource
import subprocess
import time
from threading import Event, Thread
import warnings

import numpy as np
from threadpoolctl import threadpool_limits

from . import artifacts, datasets
from .common import CLASSES, digest_file, digest_json, identifier, read_json, write_json
from .estimators import make_estimator
from .evaluation import aligned_scores, choose_threshold, slices
from .features import contracts
from .preprocessing import Preprocessor
from .splitting import conflicts, grouped_split, matrix_keys, overlap, row_keys, select_columns, support


def settings(path):
    run = read_json(path)
    registry = read_json(path.parent / run["datasets"])
    features = contracts(read_json(path.parent / run["features"]))
    dataset = registry[run["dataset"]]
    if dataset["diagnostic_only"] is not True or dataset["loader"] not in datasets.LOADERS:
        raise ValueError("V1 requires a registered diagnostic dataset")
    if (type(run["threads"]) is not int or not 1 <= run["threads"] <= 2
            or type(run["validation_folds"]) is not int or not 2 <= run["validation_folds"] <= 10
            or type(run["seed"]) is not int or not 0 <= run["seed"] < 2**32):
        raise ValueError("Invalid CPU, seed or split config")
    identifier(run["version"])
    seen = set()
    for item in run["candidates"]:
        name = identifier(item["id"])
        if name in seen:
            raise ValueError("Duplicate candidate")
        seen.add(name)
        features[item["features"]]
        make_estimator(item["model"], item["params"], run["seed"], run["threads"])
    expected = {("protocol_only", "dummy"), ("protocol_only", "logistic")} | {
        (feature, model) for feature in ("full42", "flow6") for model in ("logistic", "random_forest")}
    options = {(item["features"], item["model"]) for item in run["candidates"]}
    if not expected <= options or run["group_contract"] not in features:
        raise ValueError("Required V1 feature sets or split contract missing")
    return run, dataset, features


def available_kib():
    return int(next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines()
                    if line.startswith("MemAvailable:")))


@contextmanager
def resource_sample(budget):
    stop = Event()
    start = time.monotonic()
    result = {"sampled_peak_rss_kib": 0, "soft_budget_kib": budget}

    def sample():
        while not stop.is_set():
            rss = int(next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
                           if line.startswith("VmRSS:")))
            result["sampled_peak_rss_kib"] = max(result["sampled_peak_rss_kib"], rss)
            stop.wait(.05)

    worker = Thread(target=sample, daemon=True)
    worker.start()
    try:
        yield result
    finally:
        stop.set()
        worker.join()
        result["seconds"] = time.monotonic() - start
        result["process_high_water_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        result["budget_exceeded"] = result["process_high_water_rss_kib"] > budget


def plan(config_path, data_root):
    """Read public train labels, verify test bytes/width only, never fit."""
    run, dataset, features = settings(config_path)
    config_digest = digest_json({"run": run, "dataset": dataset,
                                 "contracts": {name: x.snapshot() for name, x in features.items()}})
    loader, verifier = datasets.LOADERS[dataset["loader"]]
    evidence = verifier(data_root, dataset)
    roles = {"dataset": dataset, "files": evidence, "diagnostic_only": True}
    chosen = {item["features"] for item in run["candidates"]} | {run["group_contract"]}
    inputs = sorted({key for name in chosen for key in features[name].inputs})
    field_specs = features[run["group_contract"]].fields
    table = loader(data_root, dataset, "train", field_specs, inputs)
    group = features[run["group_contract"]]
    keys = row_keys(group.transform(table.features))
    train, val = grouped_split(keys, table.labels, run["seed"], run["validation_folds"])
    base = {"seed": run["seed"], "folds": run["validation_folds"], "group_contract": group.snapshot(),
            "source_train_sha256": dataset["train"]["sha256"], "target_validation_fraction": 1/run["validation_folds"],
            "validation_rows_zero_based": val.tolist(), "train_rows": len(train), "validation_rows": len(val),
            "train_support": support(table.labels[train]), "validation_support": support(table.labels[val]),
            "groups": {"train": len({keys[i] for i in train}), "validation": len({keys[i] for i in val}),
                       "shared": 0, "all_source_conflicts": conflicts(keys, table.labels)}}
    checks = {}
    for name in sorted(chosen):
        feature_keys = row_keys(features[name].transform(table.features))
        train_keys = [feature_keys[i] for i in train]
        val_keys = [feature_keys[i] for i in val]
        checks[name] = overlap(train_keys, val_keys)[1] | {
            "contract_sha256": features[name].digest,
            "train_conflicts": conflicts(train_keys, table.labels[train]),
            "validation_conflicts": conflicts(val_keys, table.labels[val])}
    if checks[run["group_contract"]]["shared_keys"]:
        raise ValueError("Grouping contract overlaps")
    return (run, dataset, features, table, train, val, base,
            {"dataset_manifest": roles, "before_fitted_preprocessing": checks,
             "config_sha256": config_digest, "test_labels_read": False})


def dry_run(config, root, output):
    available = available_kib()
    budget = min(1536 * 1024, available // 2)
    with threadpool_limits(limits=1), resource_sample(budget) as usage:
        *_, split, checks = plan(config, root)
    if usage["budget_exceeded"]:
        raise MemoryError("Dry run exceeded soft budget")
    output.mkdir(parents=True, exist_ok=False)
    write_json(output / "split_manifest.json", split)
    write_json(output / "dry_run.json", checks | {
        "status": "dry_run_no_fit", "available_kib_at_start": available, "resource": usage,
        "split_sha256": digest_json(split), "dependencies": artifacts.dependencies()})


def _git():
    def command(*args):
        return subprocess.check_output(("git", *args), text=True).strip()
    return {"commit": command("rev-parse", "HEAD"), "status": command("status", "--porcelain")}


def _rank(row):
    metric = row["validation"]["full"]
    return (-metric["macro_f1"], metric["binary"]["fpr"], -metric["binary"]["recall"],
            row["resource"]["seconds"], row["id"])


def train(config, data_root, artifact_root, run_id, *, execute=False):
    if not execute:
        raise ValueError("Training requires --execute-training")
    run_id = identifier(run_id)
    available = available_kib()
    budget = min(1536 * 1024, available // 2)
    if budget < 512 * 1024:
        raise MemoryError("Less than 512 MiB soft job budget")
    with threadpool_limits(limits=1):
        run, dataset, features, table, fit, val, split, checks = plan(config, data_root)
    dest = artifact_root / run["version"] / run_id
    dest.mkdir(parents=True, exist_ok=False)
    write_json(dest / "preflight.json", checks)
    original = select_columns(table.features, fit)
    validation = select_columns(table.features, val)
    y_fit, y_val = table.labels[fit], table.labels[val]
    del table
    provenance = _git()
    ranking = []
    for spec in run["candidates"]:
        key = spec["id"]
        contract = features[spec["features"]]
        estimator, scale = make_estimator(spec["model"], spec["params"], run["seed"], run["threads"])
        with threadpool_limits(limits=run["threads"]), resource_sample(budget) as usage:
            fit_features, val_features = contract.transform(original), contract.transform(validation)
            prep = Preprocessor(contract, scale).fit(fit_features)
            x_train = prep.transform(fit_features)
            x_val = prep.transform(val_features)
            raw_seen = overlap(row_keys(fit_features), row_keys(val_features))[1]
            train_keys = matrix_keys(x_train)
            val_keys = matrix_keys(x_val)
            seen, actual = overlap(train_keys, val_keys)
            before_fit_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            if before_fit_rss >= budget:
                raise MemoryError("Preparation exceeded soft budget before estimator fit")
            started = time.monotonic()
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                estimator.fit(x_train, y_fit)
            fit_s = time.monotonic() - started
            probability = aligned_scores(estimator, x_val)
            threshold = choose_threshold(y_val, 1 - probability[:, 0])
            validation_metrics = slices(y_val, probability, threshold, seen)
            score = {"id": key, "feature_set": contract.name, "validation": validation_metrics,
                     "validation_overlap": {"before_fitted_preprocessing": raw_seen, "actual_matrix": actual},
                     "training_matrix_conflicts": conflicts(train_keys, y_fit),
                     "validation_matrix_conflicts": conflicts(val_keys, y_val), "fit_seconds": fit_s,
                     "warnings": [str(issue.message) for issue in caught]}
        if usage["budget_exceeded"]:
            raise MemoryError(f"{key}: soft job budget exceeded; remaining fits stopped")
        eligible = (contract.name != "protocol_only" and actual["shared_keys"] == 0
                    and all(support(y_val).values()))
        score.update(resource=usage, eligible_for_selection=eligible)
        artifact = dest / key
        metadata = {"model_version": f"{run['version']}/{run_id}/{key}", "deployment_status": "diagnostic_only",
                    "dataset_sha256": {r: dataset[r]["sha256"] for r in ("train", "test")},
                    "split_sha256": digest_json(split), "contract_sha256": contract.digest, "git": provenance,
                    "eligible_for_selection": eligible, "seed": run["seed"], "threads": run["threads"],
                    "training_scope": "train_only_no_refit", "attack_threshold": threshold,
                    "threshold_policy": "validation_max_recall_minus_fpr", "calibration": "uncalibrated"}
        raw_projection = row_keys(contract.transform(original, raw_projection=True))
        artifacts.publish(artifact, estimator, prep, train_keys, raw_projection, {
            "metadata.json": metadata, "feature_schema.json": contract.snapshot(),
            "class_mapping.json": {"taxonomy": list(CLASSES), "version": "unsw-taxonomy-v1",
                                   "estimator_classes": estimator.classes_.tolist()},
            "split_manifest.json": split, "dataset_manifest.json": checks["dataset_manifest"],
            "metrics.json": score, "config.json": {"training": run, "candidate": spec},
            "dependencies.json": artifacts.dependencies()})
        ranking.append(score)
        del estimator, prep, x_train, x_val, fit_features, val_features, train_keys, val_keys, raw_projection
    winners = {}
    for track, allowed in {"offline": {"full42"}, "reduced": {"flow6", "pkt4"}}.items():
        valid = [r for r in ranking if r["feature_set"] in allowed and r["eligible_for_selection"]]
        if not valid:
            raise ValueError(f"No candidate passed clean selection for {track}")
        winners[track] = min(valid, key=_rank)["id"]
    write_json(dest / "selection.json", {"winners": winners, "config_sha256": checks["config_sha256"],
               "bundle_manifest_sha256": {name: digest_file(dest / name / "SHA256.json") for name in winners.values()},
               "selection_basis": "validation_only_macro_f1_then_binary_fpr_recall_resource",
               "test_labels_read": False, "ranking": sorted(ranking, key=_rank)})
    return dest

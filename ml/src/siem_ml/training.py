"""Preparation, gated sequential fits and immutable benchmark selection."""
from contextlib import contextmanager
from pathlib import Path
import os
import resource
import shutil
import signal
import subprocess
import time
from threading import Event, Thread

import numpy as np
from threadpoolctl import threadpool_limits

from . import artifacts, datasets
from .alerts import SCHEMA, CLOCK_POLICY
from .common import digest_file, digest_json, identifier, read_json, write_json
from .estimators import make_estimator
from .evaluation import aligned_scores, choose_threshold, score_partition, summarize
from .features import contracts
from .preprocessing import Preprocessor
from .splitting import Taxonomy, check_overlap, gate_support, sample, split_support, template_overlap, validate_split


def settings(config):
    run = read_json(config)
    spec = read_json(config.parent / run["datasets"])[run["dataset"]]
    feature = contracts(read_json(config.parent / run["features"]))
    if (not 1 <= run["threads"] <= 2 or not 100 <= run["pilot_rows"] < run["train_rows"] <= 100000
            or not 256 <= run["train_memory_mib"] <= 1536 or not 0 <= run["seed"] < 2**32):
        raise ValueError("Invalid run resource or sampling configuration")
    if spec["loader"] not in datasets.LOADERS:
        raise ValueError("Unregistered dataset")
    if len({identifier(item["id"]) for item in run["candidates"]}) != len(run["candidates"]):
        raise ValueError("Duplicate experiment identifiers")
    for item in run["candidates"]:
        feature[item["features"]]
        make_estimator(item["model"], item["params"], run["seed"], run["threads"])
    return run, spec, feature


def system_usage():
    fields = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in {"MemAvailable", "MemTotal", "SwapFree", "SwapTotal"}:
            fields[key] = int(value.split()[0])
    fields["free_disk_bytes"] = shutil.disk_usage(".").free
    return fields


@contextmanager
def resource_sample(limit_mib):
    start, cpu = time.monotonic(), time.process_time()
    initial = system_usage()
    limit = min(limit_mib * 1024, initial["MemAvailable"] - 768 * 1024)
    if limit < 256 * 1024 or initial["free_disk_bytes"] < 512 * 1024**2:
        raise MemoryError("Insufficient RAM or disk budget")
    stop = Event()
    result = {"before": initial, "rss_limit_kib": limit, "sampled_peak_rss_kib": 0}
    previous = signal.getsignal(signal.SIGUSR1)

    def abort(signum, frame):
        raise MemoryError("Resource monitor stopped the benchmark")

    def monitor():
        while not stop.wait(.25):
            status = Path("/proc/self/status").read_text().splitlines()
            rss = int(next(line.split()[1] for line in status if line.startswith("VmRSS:")))
            current = system_usage()
            result["sampled_peak_rss_kib"] = max(result["sampled_peak_rss_kib"], rss)
            if (rss > limit or current["MemAvailable"] < 512 * 1024
                    or current["free_disk_bytes"] < 300 * 1024**2
                    or initial["SwapFree"] - current["SwapFree"] > 256 * 1024):
                result["stop_snapshot"] = current | {"rss_kib": rss}
                os.kill(os.getpid(), signal.SIGUSR1)
                return

    signal.signal(signal.SIGUSR1, abort)
    watcher = Thread(target=monitor, daemon=True)
    watcher.start()
    try:
        yield result
    finally:
        stop.set()
        watcher.join()
        signal.signal(signal.SIGUSR1, previous)
        result.update(after=system_usage(), seconds=time.monotonic() - start,
                      cpu_seconds=time.process_time() - cpu,
                      process_high_water_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        result["budget_exceeded"] = result["process_high_water_rss_kib"] > limit or "stop_snapshot" in result


def prepare(config, root, cache_path):
    run, spec, features = settings(config)
    names = sorted({k for contract in features.values() for k in contract.columns})
    loader, verifier = datasets.LOADERS[spec["loader"]]
    identity = datasets.cache_identity(names, run["history"]) | {
        "annotation_parser": datasets.ANNOTATION_PARSER, "dedup_policy": datasets.DEDUP_POLICY,
        "label_policies": run["policies"],
        "feature_contracts": {key: value.snapshot() for key, value in features.items()},
    }
    with resource_sample(run["train_memory_mib"]) as measured:
        manifest = verifier(root, spec)
        if not cache_path.exists():
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            loader(root, manifest, names, run["history"], cache_path, identity)
        cache = datasets.Cache(cache_path)
        if cache.info["identity"] != identity or cache.info["dataset"] != manifest:
            raise ValueError("Prepared cache does not match projection or pinned inputs")
    if measured["budget_exceeded"]:
        raise MemoryError("Preparation exceeded budget")
    return measured


def plan_identity(config, run, spec, features, cache):
    return digest_json({
        "config": run, "spec": spec, "contracts": {k: c.snapshot() for k, c in features.items()},
        "cache": cache.info["sha256"], "sources": cache.info["dataset"],
        "implementation": datasets.implementation_digest(),
    })


def dry_run(config, root, cache_path, output):
    preparation = prepare(config, root, cache_path)
    run, spec, features = settings(config)
    cache = datasets.Cache(cache_path)
    validate_split(cache.info["scenarios"], run["split"])
    policies = {}
    output.mkdir(parents=True, exist_ok=False)
    with resource_sample(run["train_memory_mib"]) as usage:
        overlap = check_overlap(cache, sorted(cache.info["scenarios"]))
        templates = template_overlap(cache, run["split"])
        for kind, policy in run["policies"].items():
            taxonomy = Taxonomy(cache, kind, policy)
            support = split_support(cache, taxonomy, run["split"])
            try:
                gate_support(support, taxonomy.classes)
            except ValueError as exc:
                policies[kind] = {"status": "blocked", "reason": str(exc), "support": support}
                continue
            samples = {}
            for mode, n in (("pilot", run["pilot_rows"]), ("base", run["train_rows"])):
                picked, counts = sample(cache, taxonomy, run["split"]["train"], run["seed"], n)
                samples[mode] = {"rows_by_scenario": picked, "counts": counts, "rows": sum(map(len, picked.values()))}
            document = {"classes": list(taxonomy.classes), "support": support, "unmapped": taxonomy.unmapped,
                        "samples": samples, "taxonomy_version": policy["version"], "target_kind": kind,
                        "split": run["split"], "seed": run["seed"], "status": "ready"}
            write_json(output / (kind + ".json"), document)
            policies[kind] = {"status": "ready", "manifest_sha256": digest_json(document)}
    if usage["budget_exceeded"]:
        raise MemoryError("Dry run exceeded budget")
    plan = {"status": "dry_run_no_fit", "identity": plan_identity(config, run, spec, features, cache),
            "policies": policies, "split": run["split"], "canonical_cross_scenario_overlap": overlap,
            "cache_manifest_sha256": digest_file(cache_path / "manifest.json"), "template_overlap": templates,
            "preparation": preparation, "resource": usage, "dependencies": artifacts.dependencies()}
    write_json(output / "dry_run.json", plan)
    return plan


def locked(config, cache_path, dry_path, kind):
    run, spec, contracts_by_name = settings(config)
    cache = datasets.Cache(cache_path)
    plan = read_json(dry_path / "dry_run.json")
    if (plan["identity"] != plan_identity(config, run, spec, contracts_by_name, cache)
            or plan["cache_manifest_sha256"] != digest_file(cache_path / "manifest.json")):
        raise ValueError("Dry run inputs or implementation changed")
    gate = plan["policies"].get(kind, {})
    if gate.get("status") != "ready":
        raise ValueError("Label policy not ready: " + str(gate.get("reason")))
    policy = read_json(dry_path / (kind + ".json"))
    if digest_json(policy) != gate["manifest_sha256"]:
        raise ValueError("Frozen policy manifest changed")
    taxonomy = Taxonomy(cache, kind, run["policies"][kind], class_order=policy["classes"])
    return run, spec, contracts_by_name, cache, taxonomy, policy, plan


def training_rows(cache, policy, mode):
    sample_info = policy["samples"][mode]
    return np.concatenate([cache.rows(s)[positions] for s, positions in sample_info["rows_by_scenario"].items()
                           if positions])


def candidate_fit(item, cache, rows, taxonomy, contract, run):
    model, scale = make_estimator(item["model"], item["params"], run["seed"], run["threads"])
    prep = Preprocessor(contract, scale)
    data = cache.columns(rows, contract)
    prep.fit(data)
    model.fit(prep.transform(data), taxonomy.labels(rows))
    if getattr(model, "n_iter_", [0])[0] >= item["params"].get("max_iter", float("inf")):
        raise ValueError("Logistic fit reached max_iter: " + item["id"])
    return model, prep


def pilot(config, cache_path, dry_path, kind, output, execute=False):
    if not execute:
        raise ValueError("Pilot requires --execute-training")
    run, _, features, cache, taxonomy, policy, plan = locked(config, cache_path, dry_path, kind)
    rows = training_rows(cache, policy, "pilot")
    experiments = []
    candidate = next((item for item in run["candidates"] if item["features"] == "rule_aware_behavior"), run["candidates"][-1])
    items = [candidate]
    if run.get("forest"):
        forest = run["forest"]
        items.append(forest | {"features": candidate["features"], "params": forest["params"] | {"n_estimators": 16}})
    for item in items:
        with threadpool_limits(limits=run["threads"]), resource_sample(run["train_memory_mib"]) as usage:
            contract = features[item["features"]]
            model, prep = candidate_fit(item, cache, rows, taxonomy, contract, run)
            scored = score_partition(cache, run["split"]["validation"], taxonomy, model, prep, contract,
                                     np.unique(rows["template"]))
            summary = summarize(scored, run["split"]["validation"], taxonomy.classes, 0)["full"]
        if usage["budget_exceeded"]:
            raise MemoryError("Pilot exceeded budget")
        experiments.append({"candidate": item, "validation": summary, "resource": usage})
    result = {"identity": plan["identity"], "target_kind": kind, "policy_sha256": digest_json(policy),
              "rows": len(rows), "status": "pilot_passed", "experiments": experiments}
    write_json(output, result)
    return result


def run_git():
    return {"commit": subprocess.check_output(("git", "rev-parse", "HEAD"), text=True).strip(),
            "implementation_sha256": datasets.implementation_digest()}


def reload_reference(cache, scenario, taxonomy, model, prep, contract):
    table = cache.rows(scenario)
    ids = np.flatnonzero(taxonomy.labels(table) >= 0)[:128]
    probabilities = aligned_scores(model, prep.transform(cache.columns(table[ids], contract)),
                                   len(taxonomy.classes))
    return {"scenario": scenario, "positions": ids.tolist(), "probabilities": probabilities.tolist()}


def train(config, cache_path, dry_path, policy_kind, pilot_path, artifact_root, run_id, *, execute=False, parent=None):
    if not execute:
        raise ValueError("Training requires --execute-training")
    run, spec, features, cache, taxonomy, policy, plan = locked(config, cache_path, dry_path, policy_kind)
    check = read_json(pilot_path)
    if (check["status"] != "pilot_passed" or check["target_kind"] != policy_kind
            or check["identity"] != plan["identity"] or check["policy_sha256"] != digest_json(policy)):
        raise ValueError("A matching successful pilot is required")
    parent_version = None
    if parent:
        parent_meta, _ = artifacts.verify(parent)
        if parent_meta["target_kind"] != policy_kind:
            raise ValueError("Parent model target differs")
        parent_version = parent_meta["model_version"]
    rows = training_rows(cache, policy, "base")
    templates = np.unique(rows["template"])
    run_dir = artifact_root / identifier(run["version"]) / identifier(run_id)
    run_dir.mkdir(parents=True, exist_ok=False)
    ancestry = run_git()
    summaries = {}
    ranking = []
    def fit_and_publish(item):
        contract = features[item["features"]]
        with threadpool_limits(limits=run["threads"]), resource_sample(run["train_memory_mib"]) as usage:
            model, prep = candidate_fit(item, cache, rows, taxonomy, contract, run)
            scored = score_partition(cache, run["split"]["validation"], taxonomy, model, prep, contract, templates)
            threshold = choose_threshold(*scored[:2])
            validation = summarize(scored, run["split"]["validation"], taxonomy.classes, threshold, slices=True)
            reference = reload_reference(cache, run["split"]["validation"][0], taxonomy, model, prep, contract)
        if usage["budget_exceeded"]:
            raise MemoryError("Training exceeded budget")
        split = {"partitions": run["split"], "support": policy["support"], "target_kind": policy_kind,
                 "cache_sha256": cache.info["sha256"], "cache_manifest_sha256": plan["cache_manifest_sha256"]}
        metadata = {
            "model_version": f"{run['version']}/{run_id}/{item['id']}", "parent_model_version": parent_version,
            "target_kind": policy_kind, "label_policy": taxonomy.policy,
            "taxonomy": list(taxonomy.classes), "taxonomy_version": policy["taxonomy_version"],
            "input_schema": SCHEMA, "clock_policy": CLOCK_POLICY, "history": run["history"],
            "deployment_status": "experimental", "eligible_for_selection": item["model"] != "dummy",
            "confidence_threshold": threshold, "contract_sha256": contract.digest,
            "dataset_sha256": digest_json(cache.info["dataset"]), "split_sha256": digest_json(split),
            "implementation": ancestry, "train_template_ids": templates.tolist(),
        }
        metrics = {"validation": validation, "resource": usage, "train_rows": len(rows), "candidate": item}
        documents = {"metadata.json": metadata, "feature_schema.json": contract.snapshot(),
                     "class_mapping.json": {"taxonomy": list(taxonomy.classes),
                                            "estimator_classes": model.classes_.tolist()},
                     "split_manifest.json": split, "dataset_manifest.json": cache.info["dataset"],
                     "sampling_manifest.json": policy["samples"]["base"] | {"seed": run["seed"]},
                     "metrics.json": metrics, "config.json": {"run": run, "dataset": spec,
                     "feature_contract": contract.snapshot()}, "dependencies.json": artifacts.dependencies(),
                     "reload_reference.json": reference}
        path = run_dir / identifier(item["id"])
        artifacts.publish(path, model, prep, documents)
        summaries[item["id"]] = {"metrics": validation["full"], "resource": usage, "features": item["features"]}
        if metadata["eligible_for_selection"]:
            full = validation["full"]
            ranking.append((-full["macro_f1"], -full["balanced_accuracy"], full["log_loss"], item["id"]))
        print(f"Fitted {item['id']} on {len(rows)} rows", flush=True)
    for item in run["candidates"]:
        fit_and_publish(item)
    if run.get("forest"):
        best = min(ranking)[-1]
        # Pick the RF representation exclusively from logistic validation.
        fit_and_publish(run["forest"] | {"features": summaries[best]["features"]})
    winner = min(ranking)[-1]
    selected = {"winner": winner, "rank": [v[-1] for v in sorted(ranking)], "target_kind": policy_kind,
                "criterion": "validation macro-F1, balanced accuracy, log loss, candidate ID",
                "bundle_manifest_sha256": {k: digest_file(run_dir / k / "SHA256.json") for k in summaries},
                "experiments": summaries}
    write_json(run_dir / "selection.json", selected)
    return run_dir / winner

"""One locked test evaluation for the selected diagnostic bundles."""
import csv
import json
from pathlib import Path

from threadpoolctl import threadpool_limits

from . import artifacts, datasets
from .common import digest_file, identifier, read_json, write_json
from .evaluation import aligned_scores, latency, slices
from .splitting import conflicts, matrix_keys, overlap, row_keys
from .training import available_kib, resource_sample


def _exports(path, results, selection):
    with (path / "validation-comparison.csv").open("x", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("candidate", "feature_set", "eligible", "macro_f1", "binary_recall", "binary_fpr",
                         "fit_seconds", "sampled_peak_rss_kib"))
        for candidate in selection["ranking"]:
            val = candidate["validation"]["full"]
            writer.writerow((candidate["id"], candidate["feature_set"], candidate["eligible_for_selection"],
                             val["macro_f1"], val["binary"]["recall"], val["binary"]["fpr"],
                             candidate["fit_seconds"], candidate["resource"]["sampled_peak_rss_kib"]))

    with (path / "comparison.csv").open("x", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("track", "bundle", "slice", "rows", "macro_f1", "binary_recall", "binary_fpr"))
        for track, outcome in results.items():
            for name, row in outcome["test"].items():
                writer.writerow((track, outcome["model_version"], name, row["n"], row.get("macro_f1"),
                                 row.get("binary", {}).get("recall"), row.get("binary", {}).get("fpr")))
    with (path / "per-class.csv").open("x", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("track", "slice", "label", "support", "precision", "recall", "f1", "ap"))
        for track, outcome in results.items():
            for name, row in outcome["test"].items():
                for label, values in row.get("per_class", {}).items():
                    writer.writerow((track, name, label, *(values[k] for k in ("support", "precision",
                                                                             "recall", "f1", "ap"))))
    write_json(path / "confusions.json", {track: {name: {key: row.get(key) for key in
                                                       ("confusion", "confusion_normalized")}
                                               for name, row in value["test"].items()}
                                          for track, value in results.items()})
    write_json(path / "resources.json", {track: value["resource"] for track, value in results.items()})


def evaluate(run_dir: Path, root: Path, out: Path, *, approved=False, trusted=False):
    if not approved or not trusted:
        raise ValueError("Locked test requires --release-test and --trust-local-artifact")
    selection = read_json(run_dir / "selection.json")
    if selection.get("test_labels_read") is not False or set(selection["winners"]) != {"offline", "reduced"}:
        raise ValueError("Incomplete selection freeze")
    contracts = {}
    config = None
    for track, candidate in selection["winners"].items():
        path = run_dir / identifier(candidate)
        if digest_file(path / "SHA256.json") != selection["bundle_manifest_sha256"][candidate]:
            raise ValueError("Frozen bundle changed")
        _, contract = artifacts.verify(path)
        cfg = read_json(path / "dataset_manifest.json")["dataset"]
        if config is not None and cfg != config:
            raise ValueError("Selected models have different test sources")
        config = cfg
        contracts[track] = contract
    loader, verifier = datasets.LOADERS[config["loader"]]
    verifier(root, config, roles=("test",))
    # A failed release still requires operator review rather than automatically reading holdout again.
    if out.exists():
        raise FileExistsError(out)
    with (run_dir / "test-release.json").open("x") as marker:
        json.dump({"selection_sha256": digest_file(run_dir / "selection.json"), "output": str(out.resolve())}, marker)
    out.mkdir(parents=True, exist_ok=False)
    inputs = sorted({k for c in contracts.values() for k in c.inputs})
    field_specs = {k: v for c in contracts.values() for k, v in c.fields.items()}
    budget = min(1536 * 1024, available_kib() // 2)
    with threadpool_limits(limits=1):
        table = loader(root, config, "test", field_specs, inputs)
        results = {}
        for track, candidate in selection["winners"].items():
            path = run_dir / candidate
            with resource_sample(budget) as resource:
                estimator, prep, contract, metadata = artifacts.load(path, trusted=True)
                projected = contract.transform(table.features)
                matrix = prep.transform(projected)
                keys = matrix_keys(matrix)
                seen, actual = overlap(artifacts.read_keys(path), keys)
                raw = overlap(artifacts.read_keys(path, raw_projection=True),
                              row_keys(contract.transform(table.features, raw_projection=True)))[1]
                probabilities = aligned_scores(estimator, matrix)
                outcome = {"model_version": metadata["model_version"], "calibration": metadata["calibration"],
                           "threshold": metadata["attack_threshold"],
                           "test": slices(table.labels, probabilities, metadata["attack_threshold"], seen),
                           "overlap": {"actual_matrix": actual, "raw_typed_projection": raw},
                           "unknown_categories": {k: int(mask.sum()) for k, mask in prep.unknown(projected).items()},
                           "conflicts": conflicts(keys, table.labels),
                           "latency": latency(contract, prep, estimator, table.features),
                           "artifact_bytes": sum(f.stat().st_size for f in path.iterdir())}
            if resource["budget_exceeded"]:
                raise MemoryError("Locked evaluation exceeded resource budget; see release marker")
            results[track] = outcome | {"resource": resource}
            del estimator, prep, matrix, probabilities, keys, projected
    write_json(out / "test_metrics.json", results)
    _exports(out, results, selection)

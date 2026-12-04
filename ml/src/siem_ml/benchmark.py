"""Release the frozen winner's test metrics once and verify reload parity."""
from pathlib import Path
import time

import numpy as np
from threadpoolctl import threadpool_limits

from . import artifacts, training
from .common import digest_file, read_json, write_json
from .datasets import Cache, implementation_digest
from .evaluation import aligned_scores, score_partition, summarize
from .splitting import Taxonomy


def verified_cache(bundle, cache_path):
    cache = Cache(cache_path)
    provenance = read_json(bundle / "split_manifest.json")
    if digest_file(cache_path / "manifest.json") != provenance["cache_manifest_sha256"]:
        raise ValueError("Cache differs from the frozen evaluation cache")
    return cache, provenance


def verify_reload(bundle, cache_path, output, trusted=False):
    model, prep, contract, meta = artifacts.load(bundle, trusted=trusted)
    cache, _ = verified_cache(bundle, cache_path)
    reference = read_json(bundle / "reload_reference.json")
    rows = cache.rows(reference["scenario"])[reference["positions"]]
    with threadpool_limits(limits=1):
        got = aligned_scores(model, prep.transform(cache.columns(rows, contract)), len(meta["taxonomy"]))
    expected = np.asarray(reference["probabilities"])
    delta = float(np.max(np.abs(got - expected)))
    if not np.allclose(got, expected, rtol=0, atol=1e-12) or not np.array_equal(
            got.argmax(axis=1), expected.argmax(axis=1)):
        raise ValueError("Reload prediction parity failed")
    evidence = {"model_version": meta["model_version"], "rows": len(rows), "max_abs_delta": delta,
                "identical_top_class": True, "process": "fresh CLI load"}
    write_json(output, evidence)
    return evidence


def evaluate(run_dir, cache_path, output, *, approved=False, trusted=False):
    if not approved or not trusted:
        raise ValueError("Test release and artifact trust require explicit flags")
    with artifacts._lock(run_dir / ".test.lock"):
        release = run_dir / "test-release.json"
        if release.exists() or output.exists():
            raise FileExistsError("Test already released or output exists")
        selection = read_json(run_dir / "selection.json")
        bundle = run_dir / selection["winner"]
        if digest_file(bundle / "SHA256.json") != selection["bundle_manifest_sha256"][bundle.name]:
            raise ValueError("Winner differs from frozen selection")
        estimator, prep, contract, metadata = artifacts.load(bundle, trusted=True)
        cache, provenance = verified_cache(bundle, cache_path)
        taxonomy = Taxonomy(cache, metadata["target_kind"], metadata["label_policy"],
                            class_order=metadata["taxonomy"])
        scenarios = provenance["partitions"]["test"]
        max_memory = read_json(bundle / "config.json")["run"]["train_memory_mib"]
        started = time.monotonic()
        with threadpool_limits(limits=1), training.resource_sample(max_memory) as resource:
            scored = score_partition(cache, scenarios, taxonomy, estimator, prep, contract,
                                     np.array(metadata["train_template_ids"]))
            result = summarize(scored, scenarios, taxonomy.classes, metadata["confidence_threshold"], slices=True)
        if resource["budget_exceeded"]:
            raise MemoryError("Evaluation exceeded budget")
        output.parent.mkdir(parents=True, exist_ok=True)
        write_json(output, {"model_version": metadata["model_version"], "scenarios": scenarios,
                            "class_order": list(taxonomy.classes),
                            "evaluator_sha256": implementation_digest(),
                            "wall_seconds": time.monotonic() - started, "resource": resource, "test": result})
        try:
            write_json(release, {"output": str(output.resolve()), "sha256": digest_file(output)})
        except Exception:
            output.unlink()
            raise

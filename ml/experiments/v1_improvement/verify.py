"""Re-fit one locked development fold per semantic candidate in a new process."""
from pathlib import Path
import sys

import numpy as np
from threadpoolctl import threadpool_limits

import semantic as sem
from siem_ml.common import read_json, write_json
from study import DEVELOPMENT, FOLDS, TEST, Dataset, configure_vendor, load_target, lock_for, picks, predict, train


def verify(directory):
    data = Dataset(directory, DEVELOPMENT)
    if read_json(directory / "canonical_overlap.json") != {"overlap": 0, "canonical_manifest_sha256": data.hash}:
        raise ValueError("Canonical overlap check lacks a matching receipt")
    if sorted(sum(FOLDS, ())) != list(DEVELOPMENT) or set(TEST).intersection(DEVELOPMENT):
        raise ValueError("Development fold assignment leaks scenario data")
    result = {}
    for kind in ("annotation", "interval"):
        target = load_target(data, kind)
        lock = lock_for(directory, data, target)
        base = directory / kind
        name = lock["best_semantic"]
        variant, algo = name.split("_", 1)
        choice = read_json(base / "development.json")
        validation = FOLDS[0]
        idx, y, provenance = picks(data, target, tuple(s for s in DEVELOPMENT if s not in validation))
        if provenance != choice["fold_sampling"]["|".join(validation)]:
            raise ValueError("Resampled development rows do not match locked provenance")
        contract = sem.contract(variant, target.original)
        model, prep, _ = train(data, idx, y, contract, algo)
        rows = 0
        delta = 0
        with np.load(base / f"{name}.oof.npz", allow_pickle=False) as scores:
            for s in validation:
                _, actual = predict(data, target, s, model, prep, contract)
                actual = actual.astype(np.float32)
                expected = scores[s]
                if not np.array_equal(actual.argmax(1), expected.argmax(1)):
                    raise ValueError("Development re-fit changed argmax")
                delta = max(delta, float(np.max(np.abs(actual-expected))))
                rows += len(actual)
        if delta > 1e-6:
            raise ValueError("Development re-fit exceeded float32 tolerance")
        result[kind] = {"model": name, "scenarios": validation, "rows": rows, "maximum_oof_score_delta": delta,
                        "identical_argmax": True}
        print(f"Independent fit {kind}: {rows:,} development predictions, max delta {delta:.2g}", flush=True)
    write_json(directory / "development_refit_parity.json", result)


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    configure_vendor(directory)
    with threadpool_limits(limits=1):
        verify(directory)

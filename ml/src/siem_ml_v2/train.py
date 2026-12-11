"""Gated, bounded offline fitting. No work on import; no default training.

CLI requires reviewed derived JSONL (keys/features/split) and a SHA-pinned readiness
plan. It does NOT infer normal cohorts, approve data, or create a split from names.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from .features_v2 import CAT, NUM, COLUMNS
from .splitting import validate_split

GATES = ("routine_reviewed", "episode_gt_linked", "dedup_audited", "near_template_audited",
         "split_frozen", "test_frozen", "feature_contract_reviewed", "resource_plan_reviewed")

AIT_DEV_APPROVAL = "user-approval-ait-dev-v2-001"


def validate_dev_plan(plan, *, execute_training=False):
    """Separate AIT-only authorization; never flip unverified release gates to true."""
    require_execution(execute_training)
    if (plan.get("mode") != "dev-diagnostic" or plan.get("dataset") != "ait_ads_v1"
            or plan.get("approval_reference") != AIT_DEV_APPROVAL):
        raise ValueError("AIT dev-diagnostic approval/dataset/mode mismatch")
    if plan.get("status") != "dev_diagnostic_not_validated":
        raise ValueError("dev diagnostic must not claim validated status")
    return True


def require_execution(execute_training):
    if not execute_training:
        raise PermissionError("training disabled; explicit --execute-training required after approval")


def matrix(rows):
    """Allowlisted sparse dict input; no key/label columns can enter X.

    Counts use log1p with numeric -1 preserved. Signed deviation is represented
    by its absolute magnitude in the extractor. Invalid/nonfinite inputs reject.
    """
    import math
    result = []
    for row in rows:
        values = row["features"]
        if set(values) != set(COLUMNS):
            raise ValueError("feature contract mismatch")
        output = {}
        for name in CAT:
            value = values[name]
            if not isinstance(value, str) or not value or len(value) > 64:
                raise ValueError("invalid category")
            output[name] = value
        for name in NUM:
            value = values[name]
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(value) or (value < 0 and value != -1)):
                raise ValueError("invalid numeric feature")
            output[name] = -1 if value < 0 else math.log1p(value)
        result.append(output)
    if not result:
        raise ValueError("empty feature table")
    return result


class FrequencyBaseline:
    """Train-only entity/family rarity; unseen entity has no evidence, not high risk."""
    def fit(self, rows, *, execute_training=False):
        require_execution(execute_training)
        if not rows or any(row.get("split") != "train" for row in rows):
            raise ValueError("frequency baseline requires train only")
        self.counts = Counter()
        self.totals = Counter()
        for row in rows:
            keys = row["keys"]
            entity = (keys["observer"], keys["source"])
            self.counts[entity + (keys["family"],)] += 1
            self.totals[entity] += 1
        return self

    def score(self, row):
        if not hasattr(self, "counts"):
            raise ValueError("frequency baseline not fitted")
        keys = row["keys"]
        entity = (keys["observer"], keys["source"])
        total = self.totals[entity]
        return 100 * (1 - self.counts[entity + (keys["family"],)] / total) if total else None


def fit(rows, *, execute_training=False, max_rows=64000):
    require_execution(execute_training)
    if not rows or len(rows) > max_rows or any(r.get("split") != "train" for r in rows):
        raise ValueError("bounded train-only rows required")
    from sklearn.ensemble import IsolationForest
    import numpy as np
    from sklearn.feature_extraction import DictVectorizer
    from threadpoolctl import threadpool_limits
    # DictVectorizer only observes train; unseen category becomes an all-zero block.
    preprocessor = DictVectorizer(dtype=np.float32, sparse=True)
    with threadpool_limits(limits=1):
        encoded = preprocessor.fit_transform(matrix(rows))
        model = IsolationForest(n_estimators=200, max_samples=min(256, len(rows)), contamination=.05,
                                random_state=1729, n_jobs=1)
        model.fit(encoded)
    frequency = FrequencyBaseline().fit(rows, execute_training=True)
    return dict(preprocessor=preprocessor, model=model, frequency=frequency,
                version="v2-scaffold-001", columns=COLUMNS)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024**2), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_prepared(path, plan, *, max_rows=64000):
    """Read bounded train/validation; test is kept locked and never scored here."""
    if sha256(path) != plan["rows_sha256"]:
        raise ValueError("prepared rows checksum mismatch")
    groups = {key: tuple(value) for key, value in plan["group_intervals"].items()}
    split = plan["split"]
    validate_split(split, groups)
    rows, dedup, last, counts = [], set(), {}, Counter()
    with Path(path).open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            keys = row["keys"]
            run = keys["run_id"]
            if row["split"] != split.get(run):
                raise ValueError("group split mismatch")
            now = keys["available_at"]
            if not groups[run][0] <= now <= groups[run][1]:
                raise ValueError("clock outside frozen group interval")
            # Require canonical/deduplicated arrivals before consuming prepared X.
            identity = keys["dedup_key"]
            if identity in dedup:
                raise ValueError("duplicate canonical key, including cross-split")
            dedup.add(identity)
            if len(dedup) > 100000:
                raise ValueError("prepared corpus exceeds scaffold audit bound")
            order = (now, keys["arrival_seq"])
            if run in last and order <= last[run]:
                raise ValueError("prepared arrival order invalid")
            last[run] = order
            counts[row["split"]] += 1
            if row["split"] != "test":
                if len(rows) >= max_rows:
                    raise ValueError("prepared train/validation row cap exceeded")
                rows.append(row)
    if not all(counts[name] for name in ("train", "validation", "test")):
        raise ValueError("empty split")
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute-training", action="store_true")
    parser.add_argument("--rows", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--mode", choices=("validated", "dev-diagnostic"), default="validated")
    parser.add_argument("--data-root", type=Path, default=Path("datasets/public/AIT-ADS"))
    parser.add_argument("--approval-reference")
    args = parser.parse_args(argv)
    if not args.execute_training:
        parser.error("training blocked; no fit, calibration or scoring executed")
    if args.mode == "dev-diagnostic":
        if args.out is None:
            parser.error("new --out required")
        from .ait_dev import run
        run(args.data_root, args.out, approval_reference=args.approval_reference)
        return
    if not all((args.rows, args.plan, args.out)):
        parser.error("--rows, --plan and new --out are required")
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    if any(plan.get(gate) is not True for gate in GATES) or not plan.get("approval_reference"):
        parser.error("readiness gates and external approval reference required")
    if args.out.exists():
        parser.error("output exists; immutable artifacts cannot be overwritten")
    rows = read_prepared(args.rows, plan)
    train = [row for row in rows if row["split"] == "train"]
    validation = [row for row in rows if row["split"] == "validation"]
    if len(validation) > 32000:
        parser.error("validation cap exceeded; plan a bounded calibration protocol first")
    from threadpoolctl import threadpool_limits
    from .score import PercentileScale, raw_scores
    import joblib
    args.out.mkdir(parents=True, exist_ok=False)
    with threadpool_limits(limits=1):
        bundle = fit(train, execute_training=True)
        bundle["scale"] = PercentileScale.fit(raw_scores(bundle, validation), split="validation", execute_training=True)
    joblib.dump(bundle, args.out / "model.joblib")
    import platform
    import subprocess
    from importlib.metadata import version
    git = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    metadata = dict(plan=plan, plan_sha256=sha256(args.plan), rows_sha256=sha256(args.rows),
                    model_sha256=sha256(args.out / "model.joblib"), status="candidate_not_promoted",
                    git_commit=git, python=platform.python_version(),
                    dependencies={name: version(name) for name in ("numpy", "scipy", "scikit-learn", "joblib", "threadpoolctl")},
                    contract=dict(version="v2-scaffold-001", columns=COLUMNS,
                                  categorical=CAT, numeric=NUM, transform="log1p-nonnegative-minus-one",
                                  clock="local-manager-availability-UTC-hour", long_window=86400,
                                  history_keys=128, history_per_key=2048, min_windows=12),
                    scale=dict(low=bundle["scale"].low, high=bundle["scale"].high),
                    priority_policy="provisional w1=.7 w2=.3; severity floor 75 at level>=12; not validation-selected")
    (args.out / "manifest.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (args.out / "split_v2.csv").write_text(
        "run_id,split\n" + "".join(f"{run},{split}\n" for run, split in sorted(plan["split"].items())), encoding="utf-8")
    (args.out / "model_card.md").write_text(
        "# V2 candidate\nUnsupervised anomaly ranking, not attack probability.\n"
        "Train-only preprocessing; 1/99 percentiles on validation; test not scored.\n"
        "No deployment approval. Priority weights/thresholds require separate validation freeze.\n"
        "Dataset review/provenance and limitations: see manifest plan.\n", encoding="utf-8")


if __name__ == "__main__":
    main()

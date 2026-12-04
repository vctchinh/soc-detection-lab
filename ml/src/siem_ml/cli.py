"""AIT-ADS experimental offline workflows."""
import argparse
import json
from pathlib import Path
import sys

from . import artifacts, benchmark, training
from .prediction import predict_file, schema_replay, shadow
from .common import write_json


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    default_cache = Path("ml/artifacts/work/ait-cache-v1-txt")
    for name in ("prepare", "dry-run", "pilot", "train", "retrain"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--config", type=Path, default=Path("ml/configs/training.json"))
        cmd.add_argument("--cache", type=Path, default=default_cache)
        if name in {"prepare", "dry-run"}:
            cmd.add_argument("--data-root", type=Path, default=Path("../datasets/public/AIT-ADS"))
        if name in {"dry-run", "pilot"}:
            cmd.add_argument("--out", required=True, type=Path)
        if name in {"pilot", "train", "retrain"}:
            cmd.add_argument("--plan", required=True, type=Path)
            cmd.add_argument("--policy", choices=("interval", "annotation"), default="interval")
            cmd.add_argument("--execute-training", action="store_true")
        if name in {"train", "retrain"}:
            cmd.add_argument("--pilot", required=True, type=Path)
            cmd.add_argument("--artifact-root", type=Path, default=Path("ml/artifacts"))
            cmd.add_argument("--run-id", required=True)
        if name == "retrain":
            cmd.add_argument("--parent", required=True, type=Path)
    for name in ("evaluate", "verify-reload", "predict-file", "shadow-replay", "validate-artifact"):
        cmd = sub.add_parser(name)
        cmd.add_argument("artifact", type=Path)
        if name != "validate-artifact":
            cmd.add_argument("--out", required=True, type=Path)
            cmd.add_argument("--trust-local-artifact", action="store_true")
        if name in {"evaluate", "verify-reload"}:
            cmd.add_argument("--cache", type=Path, default=default_cache)
        if name == "evaluate":
            cmd.add_argument("--release-test", action="store_true")
        if name in {"predict-file", "shadow-replay"}:
            cmd.add_argument("--batch-size", type=int, default=128)
            cmd.add_argument("--input", required=True, type=Path)
        if name == "shadow-replay":
            cmd.add_argument("--stats", required=True, type=Path)
    cmd = sub.add_parser("schema-replay")
    cmd.add_argument("--config", type=Path, default=Path("ml/configs/training.json"))
    cmd.add_argument("--input", type=Path, default=Path("../datasets/raw"))
    cmd.add_argument("--out", type=Path, required=True)
    cmd = sub.add_parser("compare")
    cmd.add_argument("left", type=Path)
    cmd.add_argument("right", type=Path)
    for name in ("promote", "rollback"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--artifact-root", type=Path, default=Path("ml/artifacts"))
        cmd.add_argument("--approve-benchmark", action="store_true")
        if name == "promote":
            cmd.add_argument("candidate")
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    action = args.action
    try:
        if action == "prepare":
            print(json.dumps(training.prepare(args.config, args.data_root, args.cache), indent=2))
        elif action == "dry-run":
            training.dry_run(args.config, args.data_root, args.cache, args.out)
            print(args.out)
        elif action == "pilot":
            training.pilot(args.config, args.cache, args.plan, args.policy, args.out, args.execute_training)
            print(args.out)
        elif action in {"train", "retrain"}:
            print(training.train(args.config, args.cache, args.plan, args.policy, args.pilot, args.artifact_root,
                                 args.run_id, execute=args.execute_training, parent=getattr(args, "parent", None)))
        elif action == "evaluate":
            benchmark.evaluate(args.artifact, args.cache, args.out, approved=args.release_test,
                               trusted=args.trust_local_artifact)
            print(args.out)
        elif action == "verify-reload":
            print(json.dumps(benchmark.verify_reload(args.artifact, args.cache, args.out, args.trust_local_artifact)))
        elif action in {"predict-file", "shadow-replay"}:
            loaded = artifacts.load(args.artifact, trusted=args.trust_local_artifact)
            if action == "shadow-replay":
                shadow(args.input, args.out, args.stats, loaded, args.batch_size)
            else:
                predict_file(args.input, args.out, loaded, args.batch_size)
            print(args.out)
        elif action == "validate-artifact":
            print(json.dumps(artifacts.verify(args.artifact)[0], indent=2))
        elif action == "schema-replay":
            run, _, features = training.settings(args.config)
            names = sorted({key for contract in features.values() for key in contract.columns})
            result = schema_replay(args.input, run["history"], names)
            write_json(args.out, result)
            print(args.out)
        elif action == "compare":
            print(json.dumps(artifacts.compare(args.left, args.right), indent=2))
        else:
            result = artifacts.update_pointer(args.artifact_root, getattr(args, "candidate", None),
                                              approve=args.approve_benchmark, rollback=action == "rollback")
            print(json.dumps(result, indent=2))
    except (ValueError, KeyError, OSError, MemoryError) as exc:
        print(f"{action}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

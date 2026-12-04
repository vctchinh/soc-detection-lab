"""Base AI V1 offline command-line interface."""
import argparse
import json
from pathlib import Path
import sys

from . import artifacts, benchmark, training
from .prediction import predict_file


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    for action, help_text in [("dry-run", "Verify inputs and plan a group split without fitting"),
                              ("train", "Explicitly fit diagnostic models after preflight")]:
        cmd = sub.add_parser(action, help=help_text)
        cmd.add_argument("--config", type=Path, default=Path("ml/configs/training.json"))
        cmd.add_argument("--data-root", type=Path, default=Path("../datasets/public/UNSW"))
        if action == "dry-run":
            cmd.add_argument("--out", required=True, type=Path)
        else:
            cmd.add_argument("--artifact-root", type=Path, default=Path("ml/artifacts"))
            cmd.add_argument("--run-id", required=True)
            cmd.add_argument("--execute-training", action="store_true")
    cmd = sub.add_parser("evaluate", help="Release the locked test for the frozen winners once")
    cmd.add_argument("run_dir", type=Path)
    cmd.add_argument("--data-root", type=Path, default=Path("../datasets/public/UNSW"))
    cmd.add_argument("--out", type=Path, required=True)
    cmd.add_argument("--release-test", action="store_true")
    cmd.add_argument("--trust-local-artifact", action="store_true")
    cmd = sub.add_parser("predict-file", help="Score bounded batches of offline NDJSON feature objects")
    cmd.add_argument("artifact", type=Path)
    cmd.add_argument("--input", required=True, type=Path)
    cmd.add_argument("--output", required=True, type=Path)
    cmd.add_argument("--batch-size", type=int, default=128)
    cmd.add_argument("--trust-local-artifact", action="store_true")
    cmd = sub.add_parser("validate-artifact", help="Verify checksums and contracts without deserializing")
    cmd.add_argument("artifact", type=Path)
    cmd = sub.add_parser("compare", help="Compare validation metrics on the same split")
    cmd.add_argument("left", type=Path)
    cmd.add_argument("right", type=Path)
    for name in ("promote", "rollback"):
        cmd = sub.add_parser(name, help=f"{name.capitalize()} only the benchmark pointer")
        cmd.add_argument("--artifact-root", type=Path, default=Path("ml/artifacts"))
        cmd.add_argument("--approve-benchmark", action="store_true")
        if name == "promote":
            cmd.add_argument("candidate", help="Relative version/run/candidate")
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.action == "dry-run":
            training.dry_run(args.config, args.data_root, args.out)
            print(args.out)
        elif args.action == "train":
            print(training.train(args.config, args.data_root, args.artifact_root, args.run_id,
                                 execute=args.execute_training))
        elif args.action == "evaluate":
            benchmark.evaluate(args.run_dir, args.data_root, args.out,
                               approved=args.release_test, trusted=args.trust_local_artifact)
        elif args.action == "predict-file":
            predict_file(args.input, args.output, artifacts.load(args.artifact, trusted=args.trust_local_artifact),
                         args.batch_size)
        elif args.action == "validate-artifact":
            print(json.dumps(artifacts.verify(args.artifact)[0], indent=2))
        elif args.action == "compare":
            print(json.dumps(artifacts.compare(args.left, args.right), indent=2))
        else:
            result = artifacts.update_pointer(args.artifact_root, getattr(args, "candidate", None),
                                              approve=args.approve_benchmark, rollback=args.action == "rollback")
            print(json.dumps(result, indent=2))
    except (ValueError, KeyError, OSError, MemoryError) as exc:
        print(f"{args.action}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

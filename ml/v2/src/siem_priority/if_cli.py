"""Offline preparation and rehearsal for the SSH Isolation Forest pilot."""
import argparse
import json
from pathlib import Path
from time import sleep

from siem_ml.alerts import timestamp

from .anomaly import COLUMNS
from .collection import digest, write_json
from .reference import Reference, clip, gate, inspect, read_config, read_records

DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "isolation_forest.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("gate", "fit"):
        command = commands.add_parser(name)
        command.add_argument("manifest", type=Path)
        if name == "fit":
            command.add_argument("--out", type=Path, required=True)
            command.add_argument("--run-id", required=True)
    intake = commands.add_parser("intake")
    intake.add_argument("--input", type=Path, required=True)
    intake.add_argument("--out", type=Path, required=True)
    intake.add_argument("--start", required=True)
    intake.add_argument("--end", required=True)
    intake.add_argument("--group", required=True)
    intake.add_argument("--acquisition", required=True)
    intake.add_argument("--role", required=True, choices=("fit", "calibration", "development"))
    evaluation = commands.add_parser("evaluate")
    evaluation.add_argument("--input", type=Path, required=True)
    evaluation.add_argument("--partition", required=True)
    evaluation.add_argument("--out", type=Path, required=True)
    evaluation.add_argument("--start", help="attested coverage start, including prelude")
    evaluation.add_argument("--bundle-root", type=Path)
    evaluation.add_argument("-k", type=int, default=10)
    shadow = commands.add_parser("shadow")
    shadow.add_argument("--input", type=Path, required=True)
    shadow.add_argument("--partition", required=True)
    shadow.add_argument("--work", type=Path, required=True)
    shadow.add_argument("--bundle", type=Path)
    shadow.add_argument("--limit", type=int, default=128)
    shadow.add_argument("--follow", action="store_true")
    for cmd in (evaluation, shadow):
        cmd.add_argument("--trust-local-artifact", action="store_true")
    queue = commands.add_parser("queue")
    queue.add_argument("input", type=Path)
    queue.add_argument("--top", type=int, default=20)
    queue.add_argument("--by", default="hybrid_priority_score",
                       choices=("severity_score", "correlation_signal", "normalized_anomaly_score", "hybrid_priority_score"))
    args = parser.parse_args()
    config = read_config(args.config)
    if args.command in {"gate", "fit"}:
        try:
            data = Reference(args.manifest)
            if args.command == "gate":
                result = gate(data, inspect(data, config), config, args.manifest.resolve().parent)
            else:
                from .forest import fit
                result = fit(data, config, args.out, args.run_id)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(json.dumps({"status": "BLOCKED", "blockers": [str(exc)]}))
            return 2
    elif args.command == "intake":
        result = clip(args.input, args.out, args.start, args.end, args.group, args.acquisition, args.role)
    elif args.command == "evaluate":
        from .if_evaluation import evaluate
        scorers = {name: load(args.bundle_root / name, config, args.trust_local_artifact)
                   if args.bundle_root else None for name in COLUMNS}
        if any(scorer is not None and scorer.candidate != name for name, scorer in scorers.items()):
            parser.error("candidate does not match bundle directory")
        start = timestamp(args.start)
        if args.start is not None and start is None:
            parser.error("--start must be an ISO timestamp with timezone")
        output, result = evaluate(read_records(args.input), args.partition, scorers, config,
                                  coverage_start=start, k=args.k)
        args.out.mkdir(parents=True, exist_ok=False, mode=0o700)
        for name, rows in output.items():
            with (args.out / f"{name}.jsonl").open("x", encoding="utf-8") as f:
                for row in rows:
                    f.write(json.dumps(row, allow_nan=False) + "\n")
        write_json(args.out / "summary.json", result)
    elif args.command == "shadow":
        from .shadow import poll
        scorer = load(args.bundle, config, args.trust_local_artifact) if args.bundle else None
        fingerprint = digest(args.bundle / "sha256.json") if args.bundle else None
        while True:
            result = poll(args.input, args.work, args.partition, scorer, config,
                          bundle_fingerprint=fingerprint, limit=args.limit)
            if not args.follow:
                break
            if result["consumed"]:
                print(json.dumps(result), flush=True)
            if not result["batch_limit_reached"]:
                sleep(1)
    else:
        from .shadow import queue
        result = queue(args.input, args.by, args.top)
    print(json.dumps(result, indent=2, allow_nan=False))
    if args.command == "fit" and result["status"] != "READY FOR PILOT TRAINING":
        return 2
    return 0


def load(path, config, trusted):
    from .forest import load as load_forest
    scorer, metadata = load_forest(path, trust=trusted)
    if metadata["hybrid"] != config["hybrid"]:
        raise ValueError("hybrid config mismatches pilot bundle")
    return scorer


if __name__ == "__main__":
    raise SystemExit(main())

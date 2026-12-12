"""Read-only inputs and exclusive V2 output commands."""
import argparse
import json
from pathlib import Path

from .collection import collect
from .manifest import Manifest
from .replay import replay_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("collect")
    audit.add_argument("--raw", required=True, type=Path)
    audit.add_argument("--snapshots", required=True, type=Path)
    audit.add_argument("--auth", nargs="*", default=[], type=Path)
    audit.add_argument("--manager", nargs="*", default=[], type=Path)
    audit.add_argument("--legacy-auth-clock", nargs=2, metavar=("YEAR", "OFFSET"))
    audit.add_argument("--out", required=True, type=Path)
    replay = commands.add_parser("replay")
    replay.add_argument("--input", required=True, type=Path)
    replay.add_argument("--partition", required=True)
    replay.add_argument("--out", required=True, type=Path)
    gate = commands.add_parser("readiness")
    gate.add_argument("manifest", type=Path)
    args = parser.parse_args()
    if args.command == "collect":
        result = collect(args.raw, args.snapshots, args.auth, args.manager, args.out, args.legacy_auth_clock)
    elif args.command == "replay":
        result = replay_file(args.input, args.out, args.partition)
    else:
        from .training import readiness
        result = readiness(Manifest(args.manifest))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

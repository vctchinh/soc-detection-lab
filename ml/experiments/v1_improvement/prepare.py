"""Build an isolated semantic cache from pinned AIT-ADS Manager records."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import semantic as sem
from siem_ml.common import digest_file, write_json
from siem_ml.datasets import Cache
from siem_ml.splitting import check_overlap
from study import CACHE, ROOT, protected_hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--public", type=Path, default=ROOT.parent / "datasets/public/AIT-ADS")
    parser.add_argument("--workers", type=int, default=3, choices=(1, 2, 3))
    args = parser.parse_args()
    destination = args.out / "features"
    destination.mkdir(parents=True, exist_ok=False)
    write_json(args.out / "protected_before.json", protected_hashes())
    cache = Cache(CACHE)
    scenarios = sorted(cache.info["scenarios"])
    write_json(args.out / "canonical_overlap.json",
               {"overlap": check_overlap(cache, scenarios), "canonical_manifest_sha256": digest_file(CACHE / "manifest.json")})
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        jobs = [pool.submit(sem.build_scenario, cache, s, args.public, destination) for s in scenarios]
        for job in jobs:
            job.result()


if __name__ == "__main__":
    main()

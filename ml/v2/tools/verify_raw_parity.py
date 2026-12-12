"""Verify saved warm vectors against standalone raw collector replay before fit."""
import argparse
import gzip
import json
from pathlib import Path
from zipfile import ZipFile

from siem_ml.alerts import timestamp

from siem_priority.behavior import BehavioralHistory, raw_event, vector
from siem_priority.collection import digest, write_json
from siem_priority.pilot import CANDIDATES, RAW_ROUTES
from siem_priority.public_reference import file_copy_filter, load, split_name, zip_lines


def verify_group(archive_path, group, route, reference_path, ref):
    with gzip.open(reference_path, "rt", encoding="utf-8") as stream:
        positions = {int(i * (ref["rows"] - 1) / 15) for i in range(16)}
        witnesses = [json.loads(line) for i, line in enumerate(stream) if i in positions]
    by_member = {}
    for row in witnesses:
        line = row["lineage"]
        by_member.setdefault(line["member"], {})[line["line"]] = row
    start, end = map(timestamp, group["simulation_utc"])
    year = int(group["simulation_utc"][0][:4])
    checked = 0
    with ZipFile(archive_path) as archive:
        for logical in sorted({split_name(member)[0] for member in by_member}):
            members = sorted((member for member in group["selected_members"] if split_name(member)[0] == logical),
                             key=lambda member: (-split_name(member)[1], member))
            inventory = {entry.filename for entry in archive.infolist()}
            entries = [{"path": member, "label_path": "labels/" + member[7:] in inventory} for member in members]
            exclude = file_copy_filter(archive, entries)
            history = BehavioralHistory()
            for member in (name for name in members if name not in exclude):
                observer, required = member.split("/")[1], by_member.get(member, {})
                for number, raw in enumerate(zip_lines(archive, member), 1):
                    event = raw_event(route, raw.decode("utf-8", errors="replace"), observer, logical, year=year)
                    if event and start <= event.available_at < end:
                        values, quality = history.observe(event)
                        if number in required:
                            actual = {name: vector(values, route, name) for name in CANDIDATES}
                            if quality != "warm" or actual != required[number]["vectors"]:
                                raise ValueError(f"raw replay feature drift at {member}:{number}")
                            checked += 1
    if checked != len(witnesses):
        raise ValueError("missing parity witness")
    return {"witnesses": len(witnesses), "exact_context_and_history": checked, "vectors_compared": checked * len(CANDIDATES)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest_path = args.prepared / "dataset_manifest.json"
    manifest = load(manifest_path)
    results = {}
    for route in RAW_ROUTES:
        if manifest["domains"][route]["gate"]["status"] != "READY":
            continue
        for role, ref in manifest["domains"][route]["reference"].items():
            group = manifest["partitions"][role]
            archive, reference = args.archives / group["archive"], args.prepared / ref["asset"]
            if digest(reference) != ref["sha256"] or digest(archive) != group["sha256"]:
                raise ValueError("reference parity source checksum mismatch")
            results.setdefault(route, {})[role] = verify_group(archive, group, route, reference, ref)
    write_json(args.output, {"reference_sha256": digest(manifest_path), "results": results})


if __name__ == "__main__":
    main()

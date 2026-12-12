"""Materialize EVE exact lineage and compare native and Wazuh feature projections."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
from zipfile import ZipFile

from audit_ait_lds import EVE_ALERT, EVE_HEAD, eve_keys, iso, observer_map

from siem_priority.behavior import ALERT, FULL, parse_eve, remap_observer
from siem_priority.collection import digest, write_json
from siem_priority.pilot import json_line, stage
from siem_priority.public_reference import assets, load, resources, zip_lines


def ads_probes(path, start, end):
    probes = []
    keys = defaultdict(list)
    with path.open("rb") as stream:
        for line, raw in enumerate(stream, 1):
            if not EVE_ALERT.search(raw, 0, 20000):
                continue
            record = json.loads(raw)
            data = record.get("data") or {}
            at = iso(record.get("@timestamp"))
            if data.get("event_type") != "alert" or at is None or not start <= at < end:
                continue
            key, _ = eve_keys(data, iso(data.get("timestamp")))
            event = parse_eve(record)
            if key is not None:
                keys[key].append(len(probes))
            probes.append((line, event))
    return probes, keys


def match_archive(path, audit, keys, sample, output):
    exact_matches = Counter()
    first_match = {}
    sample_counts = Counter()
    start, end = map(iso, audit["simulation_utc"])
    with ZipFile(path) as archive:
        hosts = observer_map(archive)
        for item in audit["files"]:
            if item["family"] != "eve":
                continue
            resources(output)
            member = item["path"]
            observer = member.split("/")[1]
            for line, raw in enumerate(zip_lines(archive, member), 1):
                head = EVE_HEAD.search(raw, 0, 320)
                event_type = head[2].decode() if head else None
                alert = event_type == "alert" or bool(EVE_ALERT.search(raw, 0, 320))
                if not alert and (event_type is None or sample_counts[event_type] >= 64):
                    continue
                record = json.loads(raw)
                at = iso(record.get("timestamp"))
                if at is None or not start <= at < end:
                    continue
                lineage = {"member": member, "line": line, "coverage": "unknown"}
                kind = record.get("event_type")
                if kind and sample_counts[kind] < 64:
                    event = parse_eve(record, observer, full=True)
                    if event:
                        json_line(sample, {"testbed": audit["testbed"], "route": FULL, "lineage": lineage,
                                           "event_epoch": at, "event_type": kind, "context": event.context})
                        sample_counts[kind] += 1
                if not alert:
                    continue
                key, _ = eve_keys(record, at)
                for probe_id in keys.get(key, ()):
                    exact_matches[probe_id] += 1
                    if probe_id not in first_match:
                        first_match[probe_id] = (lineage, parse_eve(record, observer))
    return exact_matches, first_match, hosts, sample_counts


def compare(probes, count, first, hosts, testbed, role, output):
    columns = Counter()
    statuses = Counter()
    event_counts = Counter()
    with gzip.open(output / f"{testbed}.eve-lineage.jsonl.gz", "wt", encoding="utf-8", compresslevel=3) as stream:
        for probe_id, (line, wrapper) in enumerate(probes):
            mode = "ambiguous_exact" if count[probe_id] > 1 else "exact" if count[probe_id] == 1 else "unmatched"
            row = {"route": ALERT, "testbed": testbed, "partition": role, "ads_line": line, "match": mode,
                   "coverage": "unknown"}
            if mode == "exact":
                lineage, native = first[probe_id]
                if not wrapper or not native or native.observer not in hosts.get(wrapper.observer, ()):
                    raise ValueError(f"exact link lacks observer or parser corroboration for {testbed}:{line}")
                wrapper = remap_observer(wrapper, native.observer)
                if native.identity != wrapper.identity:
                    raise ValueError(f"adapter identity differs for exact link {testbed}:{line}")
                difference = [field for field in native.context if native.context[field] != wrapper.context[field]]
                columns.update(difference)
                event_counts["parity" if not difference else "feature_difference"] += 1
                row.update(lds=lineage, features_differ=difference)
            statuses[mode] += 1
            json_line(stream, row)
    return {"matches": dict(statuses), "context_parity": dict(event_counts), "different_columns": dict(columns)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archives", type=Path, required=True)
    p.add_argument("--ads", type=Path, required=True)
    p.add_argument("--audit", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    evidence = {item["testbed"]: item for item in load(args.audit / "alignment_summary.json")["eve_cohorts"]}
    with stage(args.output) as output:
        result = {}
        with gzip.open(output / "full-eve-context-sample.jsonl.gz", "wt", encoding="utf-8", compresslevel=3) as sample:
            for testbed, role, path, audit, _, _ in assets(args.archives, args.audit):
                summary = evidence[testbed]
                relative, sha = next(iter(summary["ads_source_sha256"].items()))
                ads_path = args.ads / relative
                if digest(ads_path) != sha:
                    raise ValueError(f"ADS provenance mismatch for {testbed}")
                probes, keys = ads_probes(ads_path, *map(iso, audit["simulation_utc"]))
                counts, first, hosts, sampled = match_archive(path, audit, keys, sample, output)
                result[testbed] = compare(probes, counts, first, hosts, testbed, role, output)
                for mode in ("exact", "ambiguous_exact"):
                    if result[testbed]["matches"].get(mode, 0) != summary["counts"].get(mode, 0):
                        raise ValueError(f"lineage count disagrees with prior evidence for {testbed}: {mode}")
                result[testbed].update(partition=role, full_eve_context_sample=dict(sampled), ads_source=relative,
                                       lds_archive=path.name, full_eve_audit=audit["family"]["eve"])
                print(testbed, result[testbed]["matches"], result[testbed]["context_parity"], flush=True)
        write_json(output / "eve_manifest.json", {"testbeds": result,
                   "lineage_assets": {p.name: digest(p) for p in output.glob("*.jsonl.gz")},
                   "selection": "schema and source lineage only; no coverage labels or reference admission"})


if __name__ == "__main__":
    main()

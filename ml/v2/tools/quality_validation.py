"""Independently recompute frozen alert scores and audit reference/queue semantics."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from zipfile import ZipFile

import numpy as np

from alert_experiment import captures, json_rows, local_parity, reference_rows
from siem_priority.alert_behavior import NETWORK, network_context
from siem_priority.alert_shadow import ExperimentalObservation, load_registry
from siem_priority.behavior import columns, parse_eve, vector
from siem_priority.collection import digest, write_json
from siem_priority.public_reference import load, zip_lines
from siem_priority.shadow import queue

BASELINE = "alert-prioritization-v2-20261208"


def verify_checksums(root):
    lines = (root / "SHA256SUMS").read_text().splitlines()
    for row in lines:
        expected, relative = row.split("  ", 1)
        if digest(root / relative) != expected:
            raise ValueError(f"baseline checksum mismatch: {relative}")
    return len(lines)


def local_vectors(args, config):
    stored_meta = load(args.baseline / "evaluation" / "coverage_report.json")["captures"]
    vectors, side = {}, {}
    for path in captures(args.raw, args.evidence, args.fresh):
        name = path.parent.name
        if digest(path) != stored_meta[name]["sha256"]:
            raise ValueError(f"local input changed: {name}")
        processor = ExperimentalObservation(name, config["hybrid"])
        rows = 0
        for ordinal, record in json_rows(path):
            rows += 1
            row, event, values, quality, group = processor.features(record)
            lineage = (name, ordinal)
            side[lineage] = {"identity": row["alert_ref"], "wazuh_level": row["wazuh_level"],
                             "family": row["event_family"], "status": row["score_status"], "quality": quality,
                             "route": event.route if event else None, "group": group}
            if event and event.route == NETWORK and group == "tcp" and values is not None:
                vectors[lineage] = {"context": vector(values, NETWORK, "context"), "quality": quality}
                if quality == "warm":
                    vectors[lineage]["context_history"] = vector(values, NETWORK, "context_history")
        if rows != stored_meta[name]["rows"]:
            raise ValueError(f"local row count changed: {name}")
    return vectors, side


def independent(model, rows):
    raw = -model.model.score_samples(np.asarray(rows, dtype=np.float32))
    reference = np.asarray(model.reference)
    low = np.searchsorted(reference, raw, side="left")
    high = np.searchsorted(reference, raw, side="right")
    return raw, (low + high) / (2 * len(reference))


def identity(row):
    return row["partition"], row["original_line"]


def verify_scoring(args, manifest, vectors, side):
    result, models = {}, {}
    for candidate in ("context", "context_history"):
        registry = load_registry(args.baseline / "models", candidate, manifest["config"]["hybrid"], True)
        model, meta, fingerprint = registry[NETWORK]
        models[candidate] = model
        if list(columns(NETWORK, candidate)) != meta["columns"]:
            raise ValueError("frozen feature contract mismatch")
        scorer_path = args.baseline / "evaluation" / f"local_scored.{candidate}.jsonl"
        rows = [record for _, record in json_rows(scorer_path)]
        if len(rows) != len(side) or {identity(row) for row in rows} != side.keys():
            raise ValueError("frozen scored lineage differs from source")
        quality_keys = {key for key, sample in vectors.items() if candidate in sample}
        scored = [row for row in rows if row["score_status"] == "scored"]
        if {identity(row) for row in scored} != quality_keys:
            raise ValueError("admission differs from frozen model policy")
        for row in rows:
            origin = side[identity(row)]
            if (row["alert_ref"], row["wazuh_level"]) != (origin["identity"], origin["wazuh_level"]):
                raise ValueError("Wazuh id/severity changed during replay")
            if row["score_status"] != "scored" and any(
                    row[key] is not None for key in ("raw_anomaly_score", "normalized_anomaly_score", "hybrid_priority_score")):
                raise ValueError("abstain row contains a model score")
        matrix = [vectors[identity(row)][candidate] for row in scored]
        raw, norm = independent(model, matrix)
        again = independent(model, matrix)
        expected = list(zip(raw, norm))
        actual = [(row["raw_anomaly_score"], row["normalized_anomaly_score"]) for row in scored]
        rescore_max = float(np.max(np.abs(np.asarray(expected) - np.asarray(actual))))
        if rescore_max > 1e-12 or not all(np.array_equal(a, b) for a, b in zip((raw, norm), again)):
            raise ValueError(f"score replay mismatch: {candidate}, delta={rescore_max}")
        hybrid = [100 * (0.7 * percentile + 0.3 * row["wazuh_level"] / 16)
                  for row, percentile in zip(scored, norm)]
        max_delta = max(abs(a - row["hybrid_priority_score"]) for a, row in zip(hybrid, scored))
        if (max_delta > 1e-12 or not np.isfinite(raw).all() or not np.isfinite(norm).all()
                or not all(0 <= value <= 1 for value in [*raw, *norm]) or not all(0 <= val <= 100 for val in hybrid)):
            raise ValueError("invalid hybrid or anomaly range")
        if any(row["scoring_provenance"]["bundle_sha256"] != fingerprint for row in scored):
            raise ValueError("scoring provenance mismatch")
        eligible = [row for row in rows if row["score_status"] != "duplicate" and
                    (row["hybrid_priority_score"] is not None or (row["wazuh_level"] or 0) >= 12)]
        def priority(row):
            if (row["wazuh_level"] or 0) >= 12:
                return 1, row["wazuh_level"]
            return 0, row["hybrid_priority_score"]
        direct_order = sorted(eligible, key=priority, reverse=True)
        actual_order = queue(scorer_path, "hybrid_priority_score", len(direct_order))
        if [identity(row) for row in actual_order] != [identity(row) for row in direct_order]:
            raise ValueError("queue tie or protected order mismatch")
        bad = list(matrix[0])
        bad[0] = float("nan")
        try:
            model.score_rows([bad])
        except ValueError:
            pass
        else:
            raise ValueError("invalid features were accepted")
        result[candidate] = {"rows": len(rows), "scores_recomputed": len(scored), "max_raw_or_ecdf_abs_delta": rescore_max,
                             "max_hybrid_abs_delta": max_delta, "exact_deterministic_repeat": True,
                             "abstain_fields_verified": len(rows) - len(scored), "nan_rejected": True,
                             "queue_rows_verified": len(direct_order), "protected_rows_verified": sum(
                                 (row["wazuh_level"] or 0) >= 12 for row in direct_order),
                             "tie_break": "physical input sequence for equal priority in the same lane"}
    return result, models


def perturb(args, manifest, model, vectors):
    ref = manifest["domains"][NETWORK]["reference"]["fit"]["asset"]
    training = reference_rows(args.baseline / "prepared", ref)
    names = columns(NETWORK, "context")
    medians = np.median(np.asarray([r["vectors"]["context"] for r in training]), axis=0)
    selected = [(key, item["context"]) for key, item in vectors.items()]
    raw, ecdf = independent(model, [x for _, x in selected])
    ordered = np.argsort(-raw, kind="stable")
    indices = list(ordered[:3]) + list(ordered[-3:])
    report = []
    for number in indices:
        key, row = selected[number]
        changed = {}
        for group, keys in (("transport_ports", ("src_port", "dest_port")), ("packet_counts", ("alert_pkts_",)),
                            ("byte_counts", ("alert_bytes_",)), ("flow_age", ("alert_flow_age",))):
            alternative = np.array(row)
            for ix, name in enumerate(names):
                if any(name.startswith(prefix) for prefix in keys):
                    alternative[ix] = medians[ix]
            new_raw, new_ecdf = independent(model, [alternative])
            changed[group] = {"raw_delta": float(new_raw[0] - raw[number]),
                              "ecdf_delta": float(new_ecdf[0] - ecdf[number])}
        report.append({"capture": key[0], "source_line": key[1], "raw": float(raw[number]),
                       "ecdf": float(ecdf[number]), "fit_median_group_substitution": changed})
    return {"method": "local score sensitivity to fit-median group replacement; correlated inputs and noncausal",
            "raw_extremes": report}


def public_parity(args, manifest, count):
    results = {}
    for role in ("fit", "calibration"):
        testbed = "russellmitchell" if role == "fit" else "santos"
        reference = reference_rows(args.baseline / "prepared", manifest["domains"][NETWORK]["reference"][role]["asset"])
        sample = [reference[i] for i in np.linspace(0, len(reference) - 1, count, dtype=int)]
        targets = defaultdict(dict)
        for row in sample:
            key = row["related_lds"]
            targets[key["member"]][key["line"]] = row
        raw = {}
        archive = args.archives / f"{testbed}_no-pcaps.zip"
        source = args.ads / "ait_ads" / f"{testbed}_wazuh.json"
        for path in (archive, source):
            pinned = manifest["source_partitions"][role]["assets_sha256"].get(str(path))
            if pinned is None:
                matches = [sha for name, sha in manifest["source_partitions"][role]["assets_sha256"].items()
                           if Path(name).name == path.name]
                pinned = matches[0] if len(matches) == 1 else None
            if pinned is None or digest(path) != pinned:
                raise ValueError(f"public parity source checksum mismatch: {path}")
        with ZipFile(archive) as stream:
            for member, needles in targets.items():
                last = max(needles)
                for line, content in enumerate(zip_lines(stream, member), 1):
                    if line in needles:
                        raw[needles[line]["ads_line"]] = json.loads(content)
                    if line >= last:
                        break
        different = Counter()
        witnesses = set()
        with source.open("rb") as stream:
            for line, content in enumerate(stream, 1):
                native = raw.get(line)
                if native is None:
                    continue
                record = json.loads(content)
                wrapped = parse_eve(record)
                source_event = parse_eve(native, wrapped.observer if wrapped else None)
                if wrapped is None or source_event is None or wrapped.identity != source_event.identity:
                    raise ValueError("public exact link failed observer-normalized identity check")
                a = network_context(wrapped, record["data"])
                b = network_context(source_event, native)
                different.update(key for key in a if a[key] != b[key])
                witnesses.add(line)
        if len(witnesses) != count or different:
            raise ValueError(f"public snapshot parity failed on {testbed}: {different}")
        results[testbed] = {"witnesses": len(witnesses), "different_features": dict(different)}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "protocol", "raw", "evidence", "fresh", "ads", "archives", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    checksum_count = verify_checksums(args.baseline)
    manifest = load(args.baseline / "prepared" / "reference_manifest.json")
    vectors, side = local_vectors(args, manifest["config"])
    validation, models = verify_scoring(args, manifest, vectors, side)
    verified = public_parity(args, manifest, load(args.protocol)["probe_pairs_per_testbed"])
    write_json(args.output, {"baseline_sha256_assets_verified": checksum_count, "protocol_sha256": digest(args.protocol),
                             "baseline_provenance_and_replay": validation,
                             "public_lds_ads_snapshot_parity": verified,
                             "local_wazuh_eve_parity": local_parity(args.baseline.parent / "multi-domain-20261208",
                                                                  captures(args.raw, args.evidence, args.fresh)),
                             "outlier_analysis": perturb(args, manifest, models["context"], vectors)})


if __name__ == "__main__":
    main()

"""Verify published Manager acquisitions and assess adaptation gates without fitting models."""

import argparse
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path

from alert_experiment import BoundedSample
from generalized_train import NAMES, read_assets, supported_rows
from native_reference import load
from siem_ml.alerts import classify, object_or_empty
from siem_priority.alert_behavior import NETWORK as BASELINE_TCP, model_group, project
from siem_priority.behavior import token, vector
from siem_priority.collection import digest, write_json
from siem_priority.generalized import HOST, NETWORK, SharedHistory, agent_key, project_alert
from siem_priority.local_collection import alert, alert_identity, clock, file_sha, name_token, validate_published
from siem_priority.native_behavior import native_projection
from siem_priority.ssh import parse_ssh

REPO = Path(__file__).resolve().parents[3]
DEFAULT_ROOT = REPO.parent / "datasets/local-adaptation"
DEFAULT_GENERALIZED = REPO / "ml/outputs/base-ai-v2/generalized-20261209"
PROTOCOL = REPO / "ml/v2/config/generalized_experiment.json"


def source_key(document, observed, projection):
    event = projection.event
    if event and event.route == NETWORK and event.identity and event.identity[1]:
        # EVE identity alone survives a second Wazuh representation with another wrapper ID.
        return token(repr(("eve_wire", event.identity[1])))
    text = document.get("full_log")
    if not isinstance(text, str) or not text.strip():
        return None
    ssh = parse_ssh(document)
    agent = agent_key(document)
    if ssh and ssh.message and ssh.message.clock:
        m = ssh.message
        return token(repr(("ssh_source", agent, observed.date().isoformat(), m.clock, m.program, m.pid, m.body)))
    channel = classify(document, object_or_empty(document.get("data")))
    if channel == "native":
        return token(repr(("native_second", agent, int(observed.timestamp()), text.strip())))
    return None


def evaluation_index(frozen):
    keys, sources, windows = set(), set(), defaultdict(list)
    count = 0
    for name, item in frozen["local"]["evaluation_captures"].items():
        file = Path(item["path"])
        if digest(file) != item["sha256"]:
            raise ValueError(f"frozen evaluation file changed: {name}")
        n = 0
        ranges = {}
        with file.open("rb") as stream:
            for raw in stream:
                doc, at = alert(raw)
                key, _ = alert_identity(doc, at)
                keys.add(key)
                if key2 := source_key(doc, at, project_alert(doc)):
                    sources.add(key2)
                observer = agent_key(doc)
                if observer:
                    lo, hi = ranges.get(observer, (at, at))
                    ranges[observer] = min(lo, at), max(hi, at)
                n += 1
        if n != item["rows"]:
            raise ValueError("frozen evaluation row count changed")
        for observer, active in ranges.items():
            windows[observer].append(active)
        count += n
    if count != 955:
        raise ValueError("expected 955 frozen evaluation alerts")
    return keys, sources, windows


def feature_summary(rows, sets, bounded):
    answer = {}
    for key, (count, minima, maxima) in rows.items():
        answer[key] = {"rows": count, "distinct_vectors": len(sets[key]),
                       "distinct_vector_count_is_lower_bound": key in bounded,
                       "variable_columns": sum(a < b for a, b in zip(minima, maxima))}
    return answer


def assess_one(path, frozen_keys, frozen_sources, eval_windows, protocol, *, diagnostic=False):
    if diagnostic:
        alerts_path = path
        inventory = {"alerts.jsonl": file_sha(path)}
        metadata, stats, cuts = {}, {}, set()
        start, end = None, None
        band = {"role": "unknown", "intended_split": "unassigned", "independence_group": None,
                "scenario": "unsealed read-only export"}
    else:
        alerts_path = path / "alerts.jsonl"
        metadata, stats, inventory = validate_published(path)
        start, end = clock(metadata["start_utc"]), clock(metadata["end_utc"])
        if end < start:
            raise ValueError("invalid published time window")
        cuts = {item["after_event_count"] for item in stats["notices"] if item["continuity_reset"]}
        band = metadata["declaration"]
    keys, sources, windows, public_keys = set(), set(), {}, set()
    counters = defaultdict(Counter)
    sets, summaries = defaultdict(set), {}
    bounded = set()
    samplers = defaultdict(lambda: BoundedSample(protocol["sampling"]["maximum_rows_per_group_acquisition_and_history_cohort"]))
    overlap_eval, overlap_sources = 0, 0
    observed = SharedHistory()
    count, resets = 0, 0
    domain_signature = tuple(band.get(key, "unknown") for key in ("manager_version", "agent_version", "suricata_version",
                                                    "ruleset_identity", "fim_configuration_identity"))
    with alerts_path.open("rb") as stream:
        for count, raw in enumerate(stream, 1):
            if count-1 in cuts:
                observed = SharedHistory()
                resets += 1
            document, at = alert(raw)
            key, _ = alert_identity(document, at)
            projection = project_alert(document)
            lineage = source_key(document, at, projection)
            overlap_eval += key in frozen_keys
            overlap_sources += lineage is not None and lineage in frozen_sources
            if lineage:
                sources.add(lineage)
            domain = classify(document, object_or_empty(document.get("data")))
            if key in keys:
                counters["duplicates"]["published_identity"] += 1
                continue
            keys.add(key)
            observer = agent_key(document)
            if observer:
                lo, hi = windows.get(observer, (at, at))
                windows[observer] = min(lo, at), max(hi, at)
            counters["domains"][domain] += 1
            counters["families"][projection.family] += 1
            if domain == "native":
                native = native_projection(document)
                if native:
                    _, (family, subtype, _, _) = native
                    if family == "ssh":
                        counters["ssh"][subtype or "unmapped"] += 1
                    if family == "privileged":
                        counters["privileged"][subtype or "unmapped"] += 1
                if projection.family == "file_integrity":
                    counters["fim_rules"][str(document["rule"].get("id"))] += 1
            if domain == "suricata_eve":
                proto = object_or_empty(document.get("data")).get("proto")
                counters["transport"][proto.lower() if isinstance(proto, str) else "unknown"] += 1
                _, _, original = project(document)
                if original and model_group(original) == "tcp":
                    counters["frozen_tcp"]["shape_rows"] += 1
            values, quality = observed.features(projection)
            event = projection.event
            counters["history"][quality] += 1
            if not event or not projection.group or values is None:
                counters["unsupported"][projection.reason or quality] += 1
                continue
            event_key = token(repr((event.observer, event.identity))) if event.identity else token(raw.hex())
            public_keys.add(event_key)
            row = {"line": count, "testbed": path.name, "event_key": event_key,
                   "route": event.route, "group": projection.group, "time": at.isoformat(),
                   "history": quality, "observer_key": token(event.observer) if event.observer else None,
                   "hour_bin": int(at.timestamp() // 3600), "context": vector(values, event.route, "context"),
                   "context_history": vector(values, event.route, "context_history") if quality == "warm" else None}
            seed_key = f"{protocol['seed']}:{path.name}:{event_key}"
            if not diagnostic:
                samplers[event.route, projection.group, "context"].add(seed_key, count, row)
                if quality == "warm":
                    samplers[event.route, projection.group, "warm"].add(seed_key, count, row)
            for candidate in NAMES[event.route]:
                if candidate != "context" and quality != "warm":
                    continue
                coordinates = tuple(vector(values, event.route, candidate))
                name = f"{event.route}/{candidate}/{projection.group}"
                n, minima, maxima = summaries.get(name, (0, coordinates, coordinates))
                summaries[name] = n + 1, tuple(map(min, minima, coordinates)), tuple(map(max, maxima, coordinates))
                if len(sets[name]) < 20000:
                    sets[name].add(coordinates)
                elif coordinates not in sets[name]:
                    bounded.add(name)
    if diagnostic and file_sha(alerts_path) != inventory["alerts.jsonl"]:
        raise ValueError("diagnostic export changed while reading")
    if not diagnostic and count != metadata["event_count"]:
        raise ValueError("published line count does not match acquisition manifest")
    samples = {}
    for (_, _, cohort), sampler in samplers.items():
        for row in sampler.rows():
            samples.setdefault(row["line"], row | {"selected_for": []})["selected_for"].append(cohort)
    evaluation_window_overlap = [observer for observer, (lo, hi) in windows.items() if any(
        earlier <= hi and lo <= later for earlier, later in eval_windows.get(observer, ()))]
    reasons = []
    if band["role"] != "routine-reference-candidate":
        reasons.append("role_outside_routine_reference")
    if band["intended_split"] not in {"fit", "calibration"}:
        reasons.append("reference_role_unassigned")
    if diagnostic:
        reasons.append("unsealed_export_without_acquisition_manifest")
    if any(stats.get(key) for key in ("gap_count", "invalid_count", "identity_conflict_count")):
        reasons.append("collection_continuity_or_identity_issue")
    if overlap_eval or overlap_sources or evaluation_window_overlap:
        reasons.append("frozen_evaluation_overlap")
    if counters["duplicates"]:
        reasons.append("published_identity_duplicates")
    if not windows:
        reasons.append("missing_observer_scope")
    for version in domain_signature:
        if version.casefold().strip() in ("unknown", "pending", "unrecorded"):
            reasons.append("software_or_ruleset_provenance_missing")
            break
    summary = {"path": str(path.resolve()), "sha256": inventory["alerts.jsonl"],
               "manifest_sha256": digest(path / "SHA256SUMS") if not diagnostic else None, "role": band["role"],
               "split": band["intended_split"], "independence_group": band["independence_group"],
               "scenario": band["scenario"], "collection_start_utc": start.isoformat() if start else None,
               "collection_end_utc": end.isoformat() if end else None, "total_alerts": count, "unique_alerts": len(keys),
               "counts": dict(counters), "collection_duplicate_count": stats.get("duplicate_count"),
               "collection_gap_count": stats.get("gap_count"), "history_resets_before_events": resets if not diagnostic else None,
               "feature_support": feature_summary(summaries, sets, bounded), "exclusion_reasons": reasons,
               "overlap": {"frozen_evaluation_identity": overlap_eval, "frozen_evaluation_source_identity": overlap_sources,
                           "frozen_evaluation_observer_windows": evaluation_window_overlap},
               "observers": {key: [lo.isoformat(), hi.isoformat()] for key, (lo, hi) in windows.items()}}
    return summary, keys, sources, windows, public_keys, list(samples.values()), domain_signature


def compare_acquisitions(assessed):
    pairs = []
    for a, b in combinations(assessed, 2):
        left, left_keys, left_sources, left_time, *_ = assessed[a]
        right, right_keys, right_sources, right_time, *_ = assessed[b]
        ids, shared_sources = len(left_keys & right_keys), len(left_sources & right_sources)
        lineage = left["independence_group"] == right["independence_group"]
        windows = sorted(key for key in left_time.keys() & right_time.keys()
                         if left_time[key][0] <= right_time[key][1] and right_time[key][0] <= left_time[key][1])
        if ids or shared_sources or lineage or windows:
            for item in (left, right):
                if "overlapping_acquisition_lineage" not in item["exclusion_reasons"]:
                    item["exclusion_reasons"].append("overlapping_acquisition_lineage")
            pairs.append({"acquisitions": [a, b], "same_alert_ids": ids, "source_identity_overlap": shared_sources,
                          "same_independence_group": lineage, "overlapping_observer_windows": windows})
    return pairs


def approved_verdict(item, review):
    if not isinstance(review, dict) or review.get("manifest_sha256") != item["manifest_sha256"]:
        return False
    if (review.get("independence_group") != item["independence_group"]
            or review.get("intended_split") != item["split"]
            or any(review.get(key) is not True for key in (
                "routine_reference_verified", "independence_verified", "contamination_reviewed"))
            or not isinstance(review.get("reviewer"), str) or not review["reviewer"].strip()
            or not isinstance(review.get("evidence"), str) or not review["evidence"].strip()):
        return False
    try:
        return clock(review.get("reviewed_at_utc")) >= clock(item["collection_end_utc"])
    except (ValueError, OverflowError):
        return False


def tactics(approved, checkpoint, protocol_path, protocol):
    reports = {"B_public_fit_local_calibration": {}, "C_public_and_local_fit": {}}
    fit_names = [name for name, value in approved.items() if value[0]["split"] == "fit"]
    cal_names = [name for name, value in approved.items() if value[0]["split"] == "calibration"]
    if not fit_names:
        reports["C_public_and_local_fit"] = {"status": "BLOCKED", "reason": "no_admitted_independent_local_fit_acquisition"}
    if not cal_names:
        reports["B_public_fit_local_calibration"] = {"status": "BLOCKED", "reason": "no_admitted_independent_local_calibration_acquisition"}
    if not approved:
        return reports, {"status": "BLOCKED", "verified_tcp_alerts": 0, "qualifying_acquisitions": 0}
    _, _, public = read_assets(checkpoint, protocol_path)
    public_keys = {row["event_key"] for role in public.values() for row in role}
    if any(public_keys & entry[4] for entry in approved.values()):
        raise ValueError("approved local acquisition overlaps a public prepared event identity")
    policy = protocol["local_reference_gate"]
    signatures = {approved[name][6] for name in cal_names}
    if cal_names:
        reports["B_public_fit_local_calibration"] = {"signatures_compatible": len(signatures) == 1, "candidates": {}}
    if fit_names:
        reports["C_public_and_local_fit"] = {"signatures_compatible": len({approved[name][6] for name in fit_names}) == 1,
                                             "candidates": {}}
    for route, names in NAMES.items():
        for candidate, display in names.items():
            for reference, split, available in (("B_public_fit_local_calibration", "calibration", cal_names),
                                                ("C_public_and_local_fit", "fit", fit_names)):
                if not available:
                    continue
                strategy = reports[reference]
                local = [row for name in available for row in approved[name][5]]
                partition = dict(public)
                partition[split] = local if split == "calibration" else public[split] + local
                picked, evidence = supported_rows(partition, route, candidate, protocol)
                measured = [row for row in picked[split] if row["testbed"] in available]
                local_count = len(measured)
                enough = local_count >= policy["minimum_rows"] and len({row["testbed"] for row in measured}) >= policy[
                    "minimum_independent_acquisitions"]
                blockers = list(evidence["blockers"])
                if not strategy["signatures_compatible"]:
                    blockers.append("incompatible_local_environment_versions")
                if split == "calibration" and not enough:
                    blockers.append("local_reference_floor_or_acquisitions")
                if not local_count:
                    blockers.append("no_admitted_local_rows_in_candidate_family")
                strategy["candidates"][display] = {
                    "status": "READY_FOR_EXPERIMENTAL_FIT_CHECKS" if not blockers else "BLOCKED",
                    "blockers": blockers, "local_rows_after_gate_filters": local_count,
                    "selected_groups": evidence["supported_groups"], "rows_by_role": {r: len(x) for r, x in picked.items()},
                }
    for strategy in reports.values():
        if "candidates" in strategy:
            strategy["status"] = ("READY_FOR_EXPERIMENTAL_FIT_CHECKS" if any(
                row["status"].startswith("READY") for row in strategy["candidates"].values()) else "BLOCKED")
    verified = {name: approved[name][0]["counts"].get("frozen_tcp", {}).get("shape_rows", 0) for name in cal_names}
    tcp_total = sum(verified.values())
    tcp_acquisitions = sum(count > 0 for count in verified.values())
    ready = (len(signatures) == 1 and tcp_total >= policy["minimum_rows"]
             and tcp_acquisitions >= policy["minimum_independent_acquisitions"])
    return reports, {"status": "READY_FOR_REFERENCE_VALIDATION" if ready else "BLOCKED",
                     "verified_tcp_alerts": tcp_total, "qualifying_acquisitions": tcp_acquisitions,
                     "per_acquisition": verified, "required_rows": policy["minimum_rows"],
                     "required_acquisitions": policy["minimum_independent_acquisitions"]}


def analyze(root, checkpoint=DEFAULT_GENERALIZED, protocol_path=PROTOCOL, reviews_path=None, diagnostic_exports=()):
    frozen_path = checkpoint / "frozen_input_manifest.json"
    frozen = load(frozen_path)
    if digest(frozen_path) != load(checkpoint / "dataset_manifest.json")["frozen_input_sha256"]:
        raise ValueError("frozen generalized input manifest mismatch")
    if digest(protocol_path) != frozen["protocol_sha256"]:
        raise ValueError("protocol differs from generalized checkpoint")
    evaluation_keys, evaluation_sources, eval_windows = evaluation_index(frozen)
    reviews = load(reviews_path) if reviews_path else {}
    if not isinstance(reviews, dict):
        raise ValueError("reviews must be a JSON object keyed by acquisition ID")
    protocol = load(protocol_path)
    assessed, unreadable = {}, {}
    for path in sorted((root / "acquisitions").glob("*")):
        if not path.is_dir() or path.name.startswith("."):
            continue
        try:
            name_token(path.name)
            if path.is_symlink():
                raise ValueError("symlinked acquisition excluded")
            assessed[path.name] = assess_one(path, evaluation_keys, evaluation_sources, eval_windows, protocol)
        except (ValueError, OSError, KeyError) as exc:
            unreadable[path.name] = str(exc)
    pairs = compare_acquisitions(assessed)
    approved = {}
    for name, entry in assessed.items():
        summary = entry[0]
        if not approved_verdict(summary, reviews.get(name)):
            summary["exclusion_reasons"].append("routine_and_independence_review_not_verified")
        if not summary["exclusion_reasons"]:
            approved[name] = entry
    reports, tcp = tactics(approved, checkpoint, protocol_path, protocol)
    summaries = {name: entry[0] for name, entry in assessed.items()}
    diagnostics = [assess_one(path, evaluation_keys, evaluation_sources, eval_windows, protocol, diagnostic=True)[0]
                   for path in diagnostic_exports]
    return {"schema": "wazuh-local-adaptation-support-1", "dataset_root": str(root.resolve()),
            "readiness_scope": "data preflight only; shadow admission, score verification and training are separate",
            "frozen_evaluation_alerts": 955, "published_acquisitions_verified": len(summaries),
            "eligible_acquisitions": sorted(approved), "unreadable_acquisitions": unreadable,
            "total_alerts": sum(row["total_alerts"] for row in summaries.values()),
            "unique_manager_alerts": len(set().union(*(entry[1] for entry in assessed.values()))),
            "acquisitions": summaries, "unsealed_diagnostics_excluded_from_reference": diagnostics,
            "overlapping_acquisition_pairs": pairs,
            "reference_strategies": reports, "frozen_tcp_local_ecdf": tcp,
            "protocol_sha256": digest(protocol_path),
            "provenance": "Operator attestations are checksum-bound. Unreviewed candidates stay out of fit and calibration."}


if __name__ == "__main__":
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    cli.add_argument("--checkpoint", type=Path, default=DEFAULT_GENERALIZED)
    cli.add_argument("--protocol", type=Path, default=PROTOCOL)
    cli.add_argument("--reviews", type=Path)
    cli.add_argument("--diagnostic-export", type=Path, action="append", default=[],
                     help="profile an unsealed Manager JSONL export without admitting any of its rows")
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    result = analyze(args.root, args.checkpoint, args.protocol, args.reviews, args.diagnostic_export)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, result)
    print(args.output)

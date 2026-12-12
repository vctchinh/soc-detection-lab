"""Measure the independent prototype on admitted Fit and Calibration Manager alerts only."""

import argparse
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path
from statistics import median
from time import perf_counter_ns

import numpy as np
from scipy.stats import spearmanr

from prototype import (
    FILE_TTL, HISTORY_TTL, MAX_EVENTS, MAX_KEYS, MAX_OBSERVERS, MAX_RECENT_IDS, SESSION_TTL, WINDOWS,
    HostSemanticPrototype, ssh_fields,
)
from siem_priority import local_collection as lc
from siem_priority.generalized import SharedHistory, agent_key, alert_clock, project_alert
from siem_priority.ssh import parse_ssh


def read(path):
    return lc.decode(path.read_bytes())


def checked_inputs(root, reviews_path):
    reviews = read(reviews_path)
    roles = {"fit": [], "calibration": []}
    pins = {}
    for acq, review in reviews.items():
        role = review["split"]
        if role not in roles:
            continue
        path = root / "acquisitions" / lc.name_token(acq)
        meta, stats, inventory = lc.validate_published(path)
        manifest_sha = lc.file_sha(path / "SHA256SUMS")
        if (manifest_sha != review["acquisition_manifest_sha256"] or meta["declaration"]["intended_split"] != role
                or not all(review[k] is True for k in ("routine_reference_verified", "independence_verified",
                                                       "contamination_reviewed"))
                or any(stats[key] for key in ("duplicate_count", "gap_count", "invalid_count", "identity_conflict_count"))):
            raise ValueError(f"Admission pin or collector integrity differs for {acq}")
        rows = [lc.alert(raw)[0] for raw in (path / "alerts.jsonl").read_bytes().splitlines(keepends=True)]
        if len(rows) != meta["event_count"]:
            raise ValueError(f"Manager alert count differs for {acq}")
        roles[role].append((acq, rows))
        pins[acq] = {"split": role, "alerts": len(rows), "acquisition_manifest_sha256": manifest_sha,
                     "alerts_sha256": inventory["alerts.jsonl"]}
    if [len(roles[role]) for role in ("fit", "calibration")] != [3, 2]:
        raise ValueError("Expected the admitted 3/2 acquisitions")
    return roles, pins


def statistics(rows, attr):
    keys = sorted({name for row in rows for name in getattr(row, attr)})
    result = {}
    for name in keys:
        values = [getattr(row, attr).get(name) for row in rows]
        if attr == "quality":
            states = Counter(value or "not_applicable" for value in values)
            applicable = len(rows) - states["not_applicable"]
            result[name] = {"applicable": applicable, "states": dict(states),
                            "missing_rate": states["missing"] / applicable if applicable else None,
                            "usable_rate": states["valid"] / applicable if applicable else None}
        else:
            applicable = sum(name in row.features for row in rows)
            known = [value for value in values if value is not None]
            distinct = Counter(known)
            numeric = bool(known) and all(type(value) in (int, float, bool) for value in known)
            result[name] = {"applicable": applicable, "available": len(known), "missing": applicable - len(known),
                            "missing_rate": (applicable - len(known)) / applicable if applicable else None,
                            "distinct": len(distinct), "variance": float(np.var(known)) if numeric else None,
                            "min": min(known) if numeric else None, "max": max(known) if numeric else None,
                            "category_counts": dict(distinct) if known and not numeric else None}
    return result


def numeric_pairs(rows, fields, *, minimum_support=20):
    names = sorted(fields)
    result = []
    for first, second in combinations(names, 2):
        complete = [(row.get(first), row.get(second)) for row in rows
                    if row.get(first) is not None and row.get(second) is not None]
        if len(complete) < minimum_support:
            continue
        a, b = np.asarray(complete, dtype=float).T
        if len(set(a)) < 2 or len(set(b)) < 2:
            continue
        different = int(np.count_nonzero(a != b))
        rho = float(spearmanr(a, b).statistic)
        if abs(rho) >= .95:
            result.append({"first": first, "second": second, "joint_support": len(a),
                           "exact_equal_fraction": 1 - different / len(a), "spearman": rho})
    return sorted(result, key=lambda p: (-abs(p["spearman"]), -p["joint_support"], p["first"], p["second"]))


def subset(rows, kind):
    if kind == "ssh":
        return [r for r in rows if "ssh_pid" in r.quality]
    if kind == "privilege":
        return [r for r in rows if r.features.get("privilege_context") is not None]
    return [r for r in rows if r.family == kind]


def summary(outcomes):
    by_group = {}
    for kind in ("host_access", "ssh", "privilege", "file_integrity"):
        selected = subset(outcomes, kind)
        by_group[kind] = {"rows": len(selected), "status": dict(Counter(r.status for r in selected)),
                          "raw_fields": statistics(selected, "quality"), "features": statistics(selected, "features")}
    return by_group


def correlations(rows):
    ssh, fim = (subset(rows, name) for name in ("ssh", "file_integrity"))
    ssh_status = {}
    for stage in ("opened", "closed"):
        group = [r for r in ssh if r.features["pam_lifecycle"] == stage]
        links = Counter(r.ssh_link for r in group)
        ssh_status[stage] = {"observations": len(group), "results": dict(links),
                             "linked_fraction": links["linked"] / len(group) if group else None,
                             "linked_with_prior_open": sum(r.features["ssh_prior_pam_open_seen"] == 1 for r in group)}
    fim_status = {}
    for stage in ("create", "modify", "delete"):
        group = [r for r in fim if r.features["fim_stage"] == stage]
        links = Counter(r.fim_link for r in group)
        fim_status[stage] = {"observations": len(group), "results": dict(links),
                             "strong_fraction": links["path_inode"] / len(group) if group else None,
                             "with_prior_create": sum(r.features["fim_prior_create_seen"] == 1 for r in group),
                             "digest_continuity": dict(Counter(
                                 str(r.features["fim_digest_continues_prev"]) for r in group))}
    return {"ssh_pam_by_stage": ssh_status, "fim_by_stage": fim_status,
            "ssh_authentication_values": dict(Counter(r.features["authentication_event"] or "no_auth_outcome" for r in ssh))}


def audit_arrival_order(rows, replayed):
    """Explain missing prior anchors offline. No future match is provided to the extractor."""
    accepts = defaultdict(list)
    missing = []
    for ordinal, (row, result) in enumerate(zip(rows, replayed, strict=True)):
        if result is None or "ssh_pid" not in result.quality:
            continue
        event = parse_ssh(row)
        fields = ssh_fields(row, event, {})
        account, pid = fields["account"], fields["ssh_pid"]
        if not account or pid is None:
            continue
        key = agent_key(row), pid, account
        at = alert_clock(row)
        if event.outcome == "success" and fields["source_ip"] and fields["source_port"]:
            accepts[key].append((ordinal, at))
        if event.session_action and result.ssh_link in ("no_prior_anchor", "late"):
            missing.append((ordinal, at, key, event.session_action, result.ssh_link))
    findings = defaultdict(Counter)
    for ordinal, at, key, stage, link in missing:
        future = [future_at for line, future_at in accepts[key] if line > ordinal and 0 <= future_at - at <= 2]
        later = "same_time_after_pam" if at in future else "later_time_after_pam_within_2s" if future else "none_within_2s"
        findings[stage][f"{link}/{later}"] += 1
    return {stage: dict(values) for stage, values in findings.items()}


def replay(rows, *, compare_chunks=False):
    extractor = HostSemanticPrototype()
    first_out = [extractor.observe(row) for row in rows]
    if compare_chunks:
        chunked = HostSemanticPrototype()
        chunks = []
        for start in range(0, len(rows), 37):
            chunks.extend(chunked.observe(row) for row in rows[start:start + 37])
        if chunks != first_out or chunked.stats != extractor.stats:
            raise ValueError("Single stream and same-state chunked replay differ")
    return first_out, dict(extractor.stats)


def old_vectors(rows):
    history = SharedHistory()
    warm = []
    for row in rows:
        projection = project_alert(row)
        result, status = history.features(projection)
        if status == "warm" and projection.group in ("host_access", "file_integrity"):
            warm.append(result)
    return warm


def benchmark(roles, repeats=9):
    results = {}
    for role, acquisitions in roles.items():
        elapsed = []
        n = sum(len(rows) for _, rows in acquisitions)
        for _ in range(repeats):
            started = perf_counter_ns()
            for _, rows in acquisitions:
                replay(rows)
            elapsed.append((perf_counter_ns() - started) / 1e9)
        middle = median(elapsed)
        results[role] = {"manager_alerts_per_pass": n, "passes": repeats, "seconds_median": middle,
                         "seconds_min": min(elapsed), "seconds_max": max(elapsed),
                         "manager_alerts_per_second_median": n / middle, "microseconds_per_manager_alert": 1e6 * middle / n}
    return results


def contract(availability):
    observed = availability["fit"]["groups"]
    categorical = {"authentication_event", "authentication_method", "pam_lifecycle", "privilege_context",
                   "privilege_action", "fim_stage", "fim_prior_stage"}
    fields = {
        family: {name: {"type": "categorical" if name in categorical else "numeric", "nullable": True,
                        "fit_available": item["available"], "fit_applicable": item["applicable"]}
                 for name, item in observed[family]["features"].items()}
        for family in ("host_access", "file_integrity")
    }
    return {
        "name": "v2-host-semantic-prototype-1", "status": "feasibility_only_no_model_or_scoring",
        "record_scope": "Manager Wazuh Host Access and FIM after existing family routing",
        "state_scope": "one instance per acquisition; observer key inside each instance",
        "clock": "Manager alert timestamp proxy; consume in arrival order and break ties by arrival",
        "state": {"history_windows_seconds": list(WINDOWS), "history_ttl_seconds": HISTORY_TTL,
                  "ssh_prior_accept_ttl_seconds": SESSION_TTL, "fim_identity_ttl_seconds": FILE_TTL,
                  "max_observers": MAX_OBSERVERS, "max_keys_per_table_per_observer": MAX_KEYS,
                  "max_events_per_history_key": MAX_EVENTS, "max_recent_ids_per_observer": MAX_RECENT_IDS,
                  "late_and_duplicate": "return current raw semantics and null history; never mutate prior state"},
        "rules": {
            "ssh": "Anchor only a prior successful auth with observer/PID/account/peer/port; never backfill PAM.",
            "fim": "Compare prior live generation using path and inode when available. Delete carries last metadata and closes generation.",
            "entity": "Counts and ratio use only prior definitive authentication outcomes, not PAM repeats.",
            "missing": "null is unknown/unavailable; zero is an observed count or no changed field against a valid reference.",
            "data_boundary": "Raw Manager alert fields only; identifiers scope state, not model features. No future or retrospective evidence.",
        },
        "compact_candidate_for_future_validation": {
            "keep_one_density_representation": "Count per fixed window; rate is algebraically redundant.",
            "host_authentication": ["authentication_event", "authentication_method", "pam_lifecycle",
                                    "ssh_prior_authenticated_session", "ssh_prior_pam_open_seen", "ssh_session_age_seconds"],
            "host_history": "Use peer counts when scoped to a known peer, otherwise account counts with an explicit scope flag. Validate adding both scopes on diverse input.",
            "fim_history": ["fim_stage", "fim_prior_stage", "fim_prior_create_seen", "fim_seconds_since_prior",
                            "fim_prior_path_event_count_60s", "fim_digest_continues_prev", "fim_size_changed"],
            "retain_diagnostic_until_supported": ["failure ratios without observed failures", "privilege categories without confirmed execution",
                                                   "owner/permissions/inode variation", "second FIM count window"],
            "risk_context": "Structured observed semantics with missingness and evidence provenance are presented separately from the frozen anomaly signal and severity.",
            "priority_policy": "No new score or weights. Protected severity lane, severity fallback and no-suppression remain requirements.",
        },
        "groups": fields,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--reviews", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    roles, pins = checked_inputs(args.root, args.reviews)
    availability, links, redundancy = {}, {}, {}
    for role, acquisitions in roles.items():
        all_rows, old = [], []
        per_acq, state, arrival = {}, {}, defaultdict(Counter)
        for acq, manager_rows in acquisitions:
            replayed, stats = replay(manager_rows, compare_chunks=True)
            found = [row for row in replayed if row is not None]
            all_rows.extend(found)
            old.extend(old_vectors(manager_rows))
            explanation = audit_arrival_order(manager_rows, replayed)
            for stage, counts in explanation.items():
                arrival[stage].update(counts)
            per_acq[acq] = correlations(found) | {"posthoc_arrival_diagnostics": explanation}
            state[acq] = stats
        groups = summary(all_rows)
        availability[role] = {"manager_alerts": sum(len(rows) for _, rows in acquisitions), "groups": groups}
        links[role] = correlations(all_rows) | {"by_acquisition": per_acq, "state_counters": state,
                                               "posthoc_arrival_diagnostics": {stage: dict(counts) for stage, counts in arrival.items()},
                                               "chunked_same_state_matches_contiguous": True}
        old_keys = [f"prior_agent_{name}_{sec}s" for name in ("count", "rate") for sec in WINDOWS]
        new = {}
        for name in ("ssh", "file_integrity"):
            group = subset(all_rows, name)
            numeric = {key for row in group for key, value in row.features.items() if type(value) in (int, float, bool)}
            new[name] = numeric_pairs([r.features for r in group], numeric)
        redundancy[role] = {"existing_v2_warm_rows": len(old), "existing_count_rate_pairs": numeric_pairs(old, old_keys),
                            "prototype_numeric_pairs_abs_spearman_ge_095_nonconstant": new}
    args.output.mkdir(mode=0o700, exist_ok=False)
    docs = {
        "feature-availability.json": {"inputs": pins, "review_map_sha256": lc.file_sha(args.reviews), "roles": availability},
        "feature-redundancy.json": {"min_joint_support": 20, "roles": redundancy},
        "correlation-statistics.json": links, "proposed-feature-contract.json": contract(availability),
        "benchmark.json": {"measurement": "preloaded parsed Manager documents, single process, includes routing and state",
                           "roles": benchmark(roles)},
    }
    for name, doc in docs.items():
        lc.write_doc(args.output / name, doc)


if __name__ == "__main__":
    main()

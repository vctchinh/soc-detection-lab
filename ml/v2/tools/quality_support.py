"""Stream all pinned ADS Wazuh exports for target-family and protocol support."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from zipfile import ZipFile

from alert_experiment import ads_phases, native_index, native_match
from siem_priority.alert_behavior import AUTH, NETWORK, PRIVILEGE, attach_history, model_group, project
from siem_priority.behavior import BehavioralHistory, token, vector
from siem_priority.collection import digest, write_json
from siem_priority.public_reference import load
from siem_ml.alerts import timestamp

TRACKS = (AUTH, PRIVILEGE, NETWORK)


def inspect_file(path, spans, merged_guard, audit_info):
    inventory, groups, states = Counter(), defaultdict(Counter), {}
    vectors, entities, hours = defaultdict(set), defaultdict(set), defaultdict(set)
    # Exact evidence is supplemental. For ADS-only acquisitions this index stays empty.
    index, observers, sim = audit_info if audit_info else ({}, {}, None)
    with path.open("rb") as records:
        for raw in records:
            record = json.loads(raw)
            payload, family, event = project(record)
            inventory[family] += 1
            if event is None:
                continue
            if sim and not sim[0] <= event.event_time < sim[1]:
                continue
            group = model_group(event)
            code = event.route + "/" + (group or "unknown")
            if group is not None:
                groups[code]["typed"] += 1
            key = event.route, event.observer
            if key not in states:
                states[key] = BehavioralHistory()
            values, quality = attach_history(event, states[key])
            if group is None or values is None:
                continue
            proof = native_match(index, observers, payload, event) if event.route != NETWORK else None
            if proof:
                groups[code]["exact_lds"] += 1
            if proof and proof.get("label_row"):
                groups[code]["known_line_label_excluded"] += 1
                continue
            at = event.event_time
            if not spans or any(lo <= at <= hi for lo, hi in merged_guard):
                groups[code]["guarded_out_or_unavailable_envelope"] += 1
                continue
            groups[code]["guarded_unlabeled"] += 1
            if quality != "warm":
                continue
            groups[code]["guarded_warm"] += 1
            if len(vectors[code]) < 6000:
                vectors[code].add(token(repr(vector(values, event.route, "context"))))
            entities[code].add(token(event.peer or event.observer))
            hours[code].add(int(at // 3600))
    return {"inventory": dict(inventory), "groups": {key: dict(cnt) | {
        "guarded_warm_distinct_context_capped": len(vectors[key]), "guarded_warm_entities": len(entities[key]),
        "guarded_warm_hour_bins": len(hours[key])} for key, cnt in groups.items()}}


def support_gate(results, partitions, manifest, protocol):
    route_output = {}
    local = manifest["domains"]
    limits = protocol["support_gate"]
    for route in TRACKS:
        group_names = {key.split("/", 1)[1] for bed in results.values() for key in bed["groups"]
                       if key.startswith(route + "/")}
        group_names.update(key.split(":", 1)[1] for key in local[route]["local_schema"] if key.startswith("group:"))
        if route == NETWORK:
            group_names.update(("tcp", "udp", "icmp", "icmpv6"))
        if route == AUTH:
            group_names.add("failure")
        route_result = {}
        for group in sorted(group_names):
            totals = {}
            for role in ("fit", "calibration"):
                cells = [results[testbed]["groups"].get(f"{route}/{group}", {}) for testbed in partitions[role]]
                totals[role] = sum(cell.get("guarded_warm", 0) for cell in cells)
            number = local[route]["local_schema"].get("group:" + group, 0)
            min_group = limits["network_rows_per_role"] if route == NETWORK else limits["native_subtype_rows_per_role"]
            checks = []
            if min(totals.values()) < min_group:
                checks.append("insufficient_guarded_warm_group_in_fit_or_calibration")
            if number < limits["min_local_schema_witnesses"]:
                checks.append("insufficient_local_schema_witnesses")
            route_result[group] = {"totals": totals, "local": number, "blockers": checks}
        if route != NETWORK:
            ready_groups = {key for key, values in route_result.items() if not values["blockers"]}
            combined = {role: sum(route_result[g]["totals"][role] for g in ready_groups)
                        for role in ("fit", "calibration")}
            route_output[route] = {"groups": route_result, "admitted_subtypes": sorted(ready_groups),
                                   "admitted_rows": combined,
                                   "training_threshold": limits["native_rows_per_role"],
                                   "status": "BLOCKED" if min(combined.values()) < limits["native_rows_per_role"] else "READY"}
        else:
            route_output[route] = {"groups": route_result}
    return route_output


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("ads", "archives", "audit", "pins", "baseline", "protocol", "output"):
        p.add_argument("--" + arg, required=True, type=Path)
    args = p.parse_args()
    protocol = load(args.protocol)
    parts = protocol["support_partitions"]
    pins = load(args.pins)["ait_ads_v1"]["files"]
    if digest(args.ads / "labels.csv") != pins["labels.csv"]["sha256"]:
        raise ValueError("ADS labels.csv checksum mismatch")
    phases = ads_phases(args.ads)
    result = {}
    acquisitions = {row["testbed"]: row for row in load(args.audit / "complete" / "acquisition_manifest.json")["archives"]}
    for role, testbeds in parts.items():
        for name in testbeds:
            path = args.ads / "ait_ads" / f"{name}_wazuh.json"
            pinned = pins[f"ait_ads/{path.name}"]["sha256"]
            if digest(path) != pinned:
                raise ValueError(f"ADS checksum mismatch: {name}")
            span = phases[name]
            guard = protocol["guard_seconds"]
            intervals = [(min(start for start, _ in span) - guard, max(end for _, end in span) + guard)]
            indexed = None
            if name in acquisitions:
                source = args.archives / f"{name}_no-pcaps.zip"
                if digest(source) != acquisitions[name]["sha256"]:
                    raise ValueError(f"LDS archive checksum mismatch: {name}")
                audit = load(args.audit / "complete" / f"{name}_audit.json")
                with ZipFile(source) as stream:
                    index, host_map = native_index(stream, audit)
                indexed = index, host_map, tuple(map(timestamp, audit["simulation_utc"]))
                lo, hi = map(timestamp, audit["attack_log_record_range_utc"])
                intervals.append((lo - guard, hi + guard))
            result[name] = inspect_file(path, span, intervals, indexed)
            result[name].update(role=role, sha256=pinned, has_lds_auth_index=indexed is not None)
            print(name, {k: v.get("guarded_warm", 0) for k, v in result[name]["groups"].items()}, flush=True)
    frozen = load(args.baseline / "prepared" / "reference_manifest.json")
    write_json(args.output, {"protocol_sha256": digest(args.protocol), "partitions": parts, "testbeds": result,
                   "gate": support_gate(result, parts, frozen, protocol),
                   "source_semantics": "pinned ADS Wazuh only; supplemented with exact auth joins on three existing LDS archives",
                   "guard_semantics": "full ADS phase envelope and LDS timeline where available, with guard; remaining coverage is unknown"})


if __name__ == "__main__":
    main()

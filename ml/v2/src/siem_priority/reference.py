"""Reference manifest, read-only collection and unsupervised training gate."""
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from hashlib import file_digest
import json
from pathlib import Path
import re
import shutil

from siem_ml.alerts import timestamp, unwrap

from .anomaly import COLUMNS, Observation, vector
from .collection import digest, lines, write_json

MANIFEST = "ssh-if-reference-1"
ROLES = ("fit", "calibration", "development", "holdout")
LOCAL = "wazuh_native_ssh"


def read_config(path):
    config = json.loads(path.read_text())
    estimator = config["estimator"]
    if (estimator.get("n_jobs") != 1 or type(estimator.get("n_estimators")) is not int
            or not 1 <= estimator["n_estimators"] <= 100
            or estimator.get("max_samples") != "auto" or estimator.get("contamination") != "auto"):
        raise ValueError("invalid pilot estimator resource profile")
    hybrid = config["hybrid"]
    a, s = hybrid["anomaly_weight"], hybrid["severity_weight"]
    if not (0 <= a <= 1 and 0 <= s <= 1 and abs(a + s - 1) < 1e-9 and hybrid["max_wazuh_level"] == 16):
        raise ValueError("invalid hybrid profile")
    gate = config["gate"]
    if (not all(type(n) is int and n > 0 for n in gate.values()) or gate["max_rows_per_role"] > 20000
            or gate["max_source_bytes"] > 64 * 1024 * 1024):
        raise ValueError("invalid gate resource profile")
    return config


class Reference:
    def __init__(self, path):
        self.path = path.resolve()
        with self.path.open("rb") as stream:
            self.sha256 = file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            doc = json.load(stream)
        if doc.get("schema") != MANIFEST:
            raise ValueError("wrong reference schema")
        self.groups = doc["groups"]
        self.review = doc.get("review", {})
        ids, acquisition, asset_hashes, lineage = set(), set(), set(), set()
        for group in self.groups:
            role, ident = group["role"], group["id"]
            if role not in ROLES or not isinstance(ident, str) or not ident or ident in ids:
                raise ValueError("invalid reference group")
            ids.add(ident)
            acq, sha = group["acquisition"], group["sha256"]
            tokens = set(group["lineage"])
            if (not isinstance(acq, str) or not acq or acq in acquisition or sha in asset_hashes
                    or tokens & lineage or not tokens or not re.fullmatch(r"[0-9a-f]{64}", sha)):
                raise ValueError("asset, acquisition or lineage shared between groups")
            acquisition.add(acq)
            asset_hashes.add(sha)
            lineage.update(tokens)
            start, end = timestamp(group["start_utc"]), timestamp(group["end_utc"])
            if start is None or end is None or end <= start:
                raise ValueError("invalid reference window")

    def source(self, group, max_bytes):
        if group["role"] == "holdout":
            raise ValueError("holdout payload is outside this workflow")
        path = self.path.parent / group["path"]
        if path.stat().st_size > max_bytes or digest(path) != group["sha256"]:
            raise ValueError(f"reference asset mismatch: {group['id']}")
        return path


@dataclass
class Cohort:
    matrix: dict = field(default_factory=lambda: defaultdict(list))
    entities: dict = field(default_factory=lambda: defaultdict(set))
    groups: list = field(default_factory=list)
    leakage: Counter = field(default_factory=Counter)


def read_records(path):
    for _, line in lines(path):
        if not line.strip():
            continue
        try:
            yield json.loads(line)
        except ValueError:
            yield None


def inspect(reference, config):
    cohort = Cohort()
    all_refs = {}
    cap = config["gate"]["max_rows_per_role"]
    read_rows = Counter()
    for group in reference.groups:
        role = group["role"]
        if role == "holdout":
            continue
        path = reference.source(group, config["gate"]["max_source_bytes"])
        start, end = timestamp(group["start_utc"]), timestamp(group["end_utc"])
        flow = Observation(group["id"], coverage_start=start)
        counts = Counter()
        for record in read_records(path):
            read_rows[role] += 1
            if read_rows[role] > cap:
                raise ValueError("cohort input cap exceeded; select narrower windows")
            try:
                at = timestamp(unwrap(record).get("timestamp"))
            except ValueError:
                at = None
            if at is None or not start <= at < end:
                counts["outside_window_or_invalid"] += 1
                continue
            row, sample, identity, source = flow.accept(record)
            if identity:
                for key in (identity, source):
                    if key and all_refs.setdefault(key, group["id"]) != group["id"]:
                        cohort.leakage[role] += 1
            counts["ssh_" + str(row["event_type"] is not None).lower()] += 1
            if sample is None:
                counts[row["score_status"]] += 1
                continue
            feature, warm, entity_key = sample
            counts["context_eligible"] += 1
            if not warm:
                counts["history_not_warm"] += 1
                continue
            # Both models use exactly the same eligible, warm rows.
            counts["paired_eligible"] += 1
            cohort.entities[role].add(entity_key)
            for candidate in COLUMNS:
                cohort.matrix[role, candidate].append(vector(feature, candidate))
        if digest(path) != group["sha256"]:
            raise ValueError(f"reference asset changed during scan: {group['id']}")
        cohort.groups.append({"id": group["id"], "role": role, "counts": dict(counts)})
    return cohort


def available_mib():
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) // 1024
    return 0


def gate(reference, cohort, config, disk_path):
    limit = config["gate"]
    blockers, gaps = [], []
    for group in reference.groups:
        if group["role"] in {"fit", "calibration"} and (
                group.get("source_kind") != LOCAL or group.get("selection") != "routine_candidate"
                or not group.get("source_ref") or not group.get("coverage_ref")
                or group.get("contamination_status") != "reviewed"
                or not group.get("contamination_notes")):
            blockers.append(f"{group['id']}: provenance, coverage or contamination review incomplete")
    if not reference.review.get("parity_evidence"):
        gaps.append("record parser/clock parity evidence on the target Wazuh export")
    if not reference.review.get("representativeness"):
        gaps.append("document routine activity and known exclusions in the reference")
    group_counts = Counter(item["role"] for item in cohort.groups if item["counts"].get("paired_eligible"))
    for role in ("fit", "calibration"):
        if group_counts[role] < limit[f"min_{role}_groups"]:
            gaps.append(f"{role}: insufficient independent acquisitions with warm SSH")
        if len(cohort.matrix[role, "context"]) < limit[f"min_{role}_rows"]:
            gaps.append(f"{role}: insufficient paired eligible rows")
    if not any(g["role"] == "development" and g["counts"].get("context_eligible") for g in cohort.groups):
        gaps.append("development cohort unavailable")
    if len(cohort.entities["fit"]) < limit["min_fit_entities"]:
        gaps.append("fit: insufficient peer/account diversity")
    variation = {}
    for name in COLUMNS:
        rows = cohort.matrix["fit", name]
        variation[name] = sum(min(col) != max(col) for col in zip(*rows))
        if variation[name] < limit["min_variable_features"]:
            gaps.append(f"{name}: insufficient feature variation")
    if cohort.leakage:
        blockers.append("overlapping canonical/source occurrences across cohorts")
    memory = available_mib()
    disk = shutil.disk_usage(disk_path).free // (1024 * 1024)
    if memory < limit["min_available_mib"] or disk < limit["min_disk_mib"]:
        blockers.append("insufficient pilot memory or disk")
    state = "BLOCKED" if blockers else "READY FOR DATA COLLECTION" if gaps else "READY FOR PILOT TRAINING"
    return {"status": state, "blockers": blockers, "gaps": gaps, "groups": cohort.groups,
            "overlap_count": dict(cohort.leakage),
            "feature_counts": {k: len(v) for k, v in COLUMNS.items()},
            "variable_fit_features": variation, "eligible_groups": dict(group_counts),
            "rows": {role: len(cohort.matrix[role, "context"]) for role in ("fit", "calibration", "development")},
            "available_mib": memory, "free_disk_mib": disk}


def clip(source, output, start, end, group_id, acquisition, role, *, max_rows=20000):
    lo, hi = timestamp(start), timestamp(end)
    if lo is None or hi is None or hi <= lo or role not in ("fit", "calibration", "development"):
        raise ValueError("invalid capture window or role")
    if source.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("capture exceeds local input budget; export a narrower window")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    dest = output / "reference.jsonl"
    count = 0
    with dest.open("x", encoding="utf-8") as writer:
        for record in read_records(source):
            try:
                at = timestamp(unwrap(record).get("timestamp"))
            except ValueError:
                continue
            if at is not None and lo <= at < hi:
                count += 1
                if count > max_rows:
                    raise ValueError("capture window too broad; retry with a new directory and smaller window")
                writer.write(json.dumps(record, separators=(",", ":")) + "\n")
    group = {"id": group_id, "role": role, "acquisition": acquisition, "lineage": [acquisition],
             "path": "reference.jsonl", "sha256": digest(dest), "start_utc": start, "end_utc": end,
             "source_kind": LOCAL, "source_ref": f"{source.resolve()} (sha256={digest(source)})",
             "coverage_ref": None, "selection": "unreviewed",
             "contamination_status": "unreviewed", "contamination_notes": None}
    write_json(output / "group.json", group)
    return {"rows": count, "draft": str(output / "group.json")}

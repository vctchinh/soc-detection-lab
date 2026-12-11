"""Read-only V2 data audit. JSON to stdout; never imports train/score or writes files.

Local replay includes duplicate arrivals to measure the actual loader stream.
No raw log/user/IP is printed: entities get deterministic pseudonymous IDs.
Missing roots are UNKNOWN, not zero-row datasets. Limits fail rather than sample.
"""
import argparse
from collections import Counter
import csv
import hashlib
from importlib.metadata import version
import json
import math
from pathlib import Path
import platform
import re

from siem_ml.alerts import fingerprint
from .features_v2 import replay
from .load import LoadStats, load_local

FIELDS = ("auth_outcome", "icmp_type_code", "failed_login_count", "behavior_deviation")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024**2), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_member(root, member):
    path = (root / member).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("manifest_path_outside_root")
    return path


def checksums(run):
    """Check every regular entry in SHA256SUMS, plus always hash alerts.json.

    Refuse traversal, absolute paths outside the run and malformed manifest lines.
    No recursive discovery of arbitrary files or shell invocation.
    """
    result = {"alerts_sha256": sha256(run / "alerts.json") if (run / "alerts.json").is_file() else None,
              "manifest_present": (run / "SHA256SUMS").is_file(), "entries": []}
    if not result["manifest_present"]:
        return result
    with (run / "SHA256SUMS").open(encoding="utf-8-sig") as stream:
        for ordinal, line in enumerate(stream, 1):
            if ordinal > 10000:
                raise ValueError("checksum_manifest_entry_cap")
            if not line.strip():
                continue
            match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line.rstrip("\r\n"))
            if not match:
                result["entries"].append(dict(line=ordinal, status="invalid_manifest_line"))
                continue
            expected, member = match.groups()
            try:
                path = safe_member(run, member)
            except ValueError:
                result["entries"].append(dict(line=ordinal, status="unsafe_path"))
                continue
            actual = sha256(path) if path.is_file() else None
            result["entries"].append(dict(member=member, expected=expected.lower(), actual=actual,
                                          status="missing" if actual is None else "match" if actual == expected.lower() else "mismatch"))
    return result


def gt_inventory(run, episode_ids):
    """Inventory assertions, not adjudication. Link only explicit exact episode_id.

    Never derive benign from run names, empty labels or time overlap. Scenario/run
    membership is not sufficient ground truth for individual aggregation episodes.
    """
    path = run / "ground_truth.csv"
    result = dict(present=path.is_file(), rows=0, asserted_kind=Counter(), explicit_episode_id=0,
                  exact_episode_matches=0, benign_routine_assertions=0,
                  verified_benign="UNKNOWN", linkage_status="BLOCKED")
    if not path.is_file():
        return result
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        result["columns"] = reader.fieldnames
        for row in reader:
            result["rows"] += 1
            if result["rows"] > 10000:
                raise ValueError("ground_truth_row_cap")
            kind = (row.get("kind") or "<missing>").strip().lower()
            result["asserted_kind"][kind] += 1
            result["benign_routine_assertions"] += int(kind in {"benign", "routine"})
            episode = row.get("episode_id")
            if episode:
                result["explicit_episode_id"] += 1
                result["exact_episode_matches"] += int(episode in episode_ids)
    if result["rows"] and result["exact_episode_matches"] == result["rows"]:
        result["linkage_status"] = "EXACT_ID_MATCH_ONLY_SEMANTICS_UNREVIEWED"
    return result


def feature_status(value):
    if value is None or value == "<missing>" or value == -1:
        return "missing"
    if value == "<not_applicable>":
        return "not_applicable"
    if value == "invalid" or (isinstance(value, float) and not math.isfinite(value)):
        return "invalid"
    return "present"


def local_audit(root, *, max_alerts=100000):
    root = Path(root).resolve()
    if not root.is_dir():
        return dict(path=str(root), exists=False, status="UNKNOWN_missing_root", metrics=None)
    stats = LoadStats()
    source, levels, groups = Counter(), Counter(), Counter()
    coverage = {name: Counter() for name in FIELDS}
    entities, run_entities, seen, within_seen, templates = {}, {}, set(), set(), Counter()
    run_episodes = {}
    duplicates, within_duplicates, mature, total, attempted = 0, 0, 0, 0, 0

    def arrivals():
        nonlocal attempted
        for status, run, value in load_local(root, stats=stats):
            attempted += 1
            if attempted > max_alerts:
                raise ValueError("local_audit_alert_cap_exceeded; no complete results")
            if status == "ok":
                yield run, value

    for row in replay(arrivals()):
        keys, features = row["keys"], row["features"]
        run, now = keys["run_id"], keys["available_at"]
        total += 1
        source[keys["source"]] += 1
        levels[str(features["rule_level"])] += 1
        groups[features["rule_group_family"]] += 1
        entity = fingerprint((keys["observer"], keys["source"])).hex()
        for mapping, identity in ((entities, entity), (run_entities, (run, entity))):
            state = mapping.setdefault(identity, dict(entity_id=entity, source=keys["source"],
                                                      alerts=0, first=now, last=now, bins=set(), mature_alerts=0))
            state["alerts"] += 1
            state["first"], state["last"] = min(state["first"], now), max(state["last"], now)
            state["bins"].add(math.floor(now / 300))
            state["mature_alerts"] += int(features["baseline_mature"] == 1)
        dedup = keys["dedup_key"]
        duplicates += int(dedup in seen)
        within_duplicates += int((run, dedup) in within_seen)
        seen.add(dedup)
        within_seen.add((run, dedup))
        # Context/rule template proxy, not text similarity or duplicate truth.
        template = (keys["source"], features["rule_level"], features["rule_group_family"],
                    *(features[name] for name in ("protocol", "dst_port_bucket", "app_protocol",
                                                  "http_method", "http_status_family", "auth_outcome",
                                                  "icmp_type_code", "native_event_family")))
        templates[template] += 1
        for name in FIELDS:
            coverage[name][feature_status(features[name])] += 1
        mature += int(features["baseline_mature"] == 1)
        # Identical ID contract to aggregate(), but no score is computed.
        episode = repr((run, keys["observer"], keys["src"], keys["family"], math.floor(now / 300)))
        run_episodes.setdefault(run, set()).add(episode)

    def summary(state):
        return {k: v for k, v in state.items() if k != "bins"} | dict(
            duration_seconds=state["last"] - state["first"], populated_300s_bins=len(state["bins"]))

    def rate(count):
        return 100 * count / total if total else None

    runs = {}
    for run in sorted(stats.runs):
        path = root / run
        counts = stats.runs[run]
        runs[run] = dict(counts=dict(counts), checksums=checksums(path),
                         empty_alert_file=(path / "alerts.json").is_file() and (path / "alerts.json").stat().st_size == 0,
                         episodes=len(run_episodes.get(run, set())),
                         ground_truth=gt_inventory(path, run_episodes.get(run, set())))
    return dict(path=str(root), exists=True, status="VERIFIED_read_only_replay", metrics=dict(
        accepted_alerts=total, total_nonblank_records=attempted, sources=source, load_counts=stats.counts,
        run_count=len(runs), empty_file_runs=[r for r, v in runs.items() if v["empty_alert_file"]],
        zero_accepted_runs=[r for r, v in runs.items() if not v["counts"].get("ok", 0)],
        rule_level=levels, rule_group_family=groups, entity_count=len(entities),
        entities=[summary(v) for _, v in sorted(entities.items())],
        run_entities=[dict(run_id=run, **summary(v)) for (run, _), v in sorted(run_entities.items())],
        dedup=dict(global_extra_occurrences=duplicates, within_run_extra_occurrences=within_duplicates,
                   unique_keys=len(seen), policy="counts only; duplicates retained in causal replay"),
        near_template=dict(unique_templates=len(templates), extra_occurrences=sum(n - 1 for n in templates.values()),
                           alerts_in_repeated_templates=sum(n for n in templates.values() if n > 1),
                           method="exact equality of coarse context tuple; no IDs/text/endpoints/time/history; proxy not duplicate truth"),
        feature_coverage={name: {status: dict(count=counts[status], percent_of_all_accepted=rate(counts[status]))
                                for status in ("missing", "not_applicable", "invalid", "present")}
                          for name, counts in coverage.items()},
        baseline_mature=dict(count=mature, percent_of_all_accepted=rate(mature), min_reference_windows=12,
                             caveat="computed flag only; zero bins do not prove continuous capture or routine")),
        runs=runs, cohort_status="BLOCKED_pending_independent_routine_review_and_episode_GT_semantics")


def ait_inventory(root, registry):
    root = Path(root).resolve()
    if not root.is_dir():
        return dict(path=str(root), exists=False, status="UNKNOWN_missing_root", files=None)
    config = json.loads(Path(registry).read_text(encoding="utf-8"))["ait_ads_v1"]
    expected = dict(config["files"])
    expected.update({v["path"]: v for v in config["annotations"]["files"].values()})
    files = []
    for member, spec in sorted(expected.items()):
        path = safe_member(root, member)
        actual = sha256(path) if path.is_file() else None
        files.append(dict(member=member, bytes=path.stat().st_size if actual else None,
                          sha256=actual, expected_sha256=spec["sha256"],
                          status="missing" if actual is None else "match" if actual == spec["sha256"] else "mismatch"))
    return dict(path=str(root), exists=True, status="VERIFIED_file_inventory_only", files=files,
                caveat="hash inventory only; no new AIT event replay/annotation alignment/benign verification")


def audit(raw_root, ait_root, registry):
    return dict(runtime=dict(python=platform.python_version(), platform=platform.platform(),
                             dependencies={name: version(name) for name in ("numpy", "scipy", "scikit-learn", "joblib", "threadpoolctl")}),
                local=local_audit(raw_root), ait=ait_inventory(ait_root, registry),
                training_readiness="NOT_READY", approval=False,
                note="read-only statistics, no fit/model scoring/calibration/artifacts; no gate automatically approved")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-root", default="datasets/raw")
    parser.add_argument("--ait-root", default="datasets/public/AIT-ADS")
    parser.add_argument("--registry", default="ml/configs/datasets.json")
    args = parser.parse_args(argv)
    print(json.dumps(audit(args.raw_root, args.ait_root, args.registry), indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

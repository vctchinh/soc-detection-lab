"""Summarize committed shadow output and instrument a read-only offline replay."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import os
import resource
from time import perf_counter_ns, process_time

import numpy as np

from local_host_shadow import CONFIG, FileSource, Processor, consume, inspect, load_bundle, read, verify_runtime_directory
from siem_priority import local_collection as lc


def distribution(values, divisor=1):
    if not values:
        return {"count": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None}
    values = np.asarray(values) / divisor
    percentiles = np.percentile(values, [50, 95, 99])
    return {"count": len(values), **dict(zip(("p50_ms", "p95_ms", "p99_ms"), map(float, percentiles)))}


def summarize(work, poll_log=None):
    committed = inspect(work)
    timings = defaultdict(list)
    manager_to_result, manager_to_observation = [], []
    telemetry = Counter()
    counts = Counter()
    lanes = Counter()
    seen_ends = {}
    gaps, overlaps = 0, 0
    with Path(committed["journal"]).open("rb") as stream:
        while stream.tell() < committed["committed_bytes"]:
            record = json.loads(stream.readline())
            counts[record["score_status"]] += 1
            level = record["wazuh_level"]
            lane = "protected" if level is not None and level >= 12 else (
                "severity_fallback" if record["hybrid_priority_score"] is None else "hybrid")
            lanes[lane] += 1
            if record["arrival_seq"] != sum(counts.values()):
                raise ValueError("Journal sequence differs")
            source = record["source"]
            previous = seen_ends.get(source["inode"], source["start"])
            gaps += source["start"] > previous
            overlaps += source["start"] < previous
            seen_ends[source["inode"]] = source["end"]
            for key, value in record["latency_ns"].items():
                if value is not None:
                    timings[key].append(value)
            if record["manager_to_result_ms"] is not None:
                manager_to_result.append(record["manager_to_result_ms"])
                manager_to_observation.append(record["manager_to_observation_ms"])
            context = record.get("semantic_context") or {}
            if context:
                telemetry["semantic_rows"] += 1
            if context.get("family") == "file_integrity":
                telemetry["fim_rows_with_semantic_context"] += 1
                meta = context["audit_observability"]
                telemetry["fim_actor_observed"] += meta["file_actor_observed"]
                telemetry["fim_process_observed"] += meta["file_process_observed"]
            elif "ssh_pid" in (context.get("quality") or {}):
                meta = context["audit_observability"]
                telemetry["ssh_rows_with_semantic_context"] += 1
                telemetry["ssh_authentication_outcome_observed"] += meta["authentication_outcome_observed"]
                telemetry["ssh_pam_stage_observed"] += meta["pam_stage_observed"]
                telemetry["ssh_causal_session_links"] += context["ssh_link"] == "linked"
                telemetry["ssh_semantic_action_outcome_observed"] += meta["ssh_session_action_outcome"] is not None
    if dict(counts) != committed["statuses"]:
        raise ValueError("Committed status counts differ")
    n = committed["rows"]
    out = committed | {
        "health": {"checked_rows": n, "record_count_discrepancy": n - sum(counts.values()),
                   "offset_gaps_within_inode": gaps, "offset_overlaps_within_inode": overlaps,
                   "duplicate_rows": counts["duplicate"], "identity_conflicts": counts["identity_conflict"],
                   "invalid_rows": counts["invalid"], "coverage": counts["scored"] / n if n else None,
                   "lane_counts": dict(lanes), "unscored_fraction": (n - counts["scored"]) / n if n else None,
                   "severity_fallback_rate": lanes["severity_fallback"] / n if n else None},
        "latency": {key: distribution(values, 1e6) for key, values in timings.items()},
        "manager_to_observation_proxy": distribution(manager_to_observation),
        "manager_to_result_proxy": distribution(manager_to_result),
        "negative_manager_to_result_proxy_samples": sum(value < 0 for value in manager_to_result),
        "telemetry": dict(telemetry),
    }
    if poll_log:
        polls = [json.loads(line) for line in poll_log.read_text().splitlines()]
        elapsed = sum(p["poll_wall_ms"] for p in polls)
        out["polls"] = {"poll_count": len(polls), "poll_wall": distribution([p["poll_wall_ms"] for p in polls]),
                        "source_read": distribution([p["source_read_ms"] for p in polls]),
                        "rows_per_second_during_active_polls": 1000 * sum(p["consumed"] for p in polls) / elapsed if elapsed else None,
                        "poll_cpu_seconds": sum(p["poll_cpu_ms"] for p in polls) / 1000,
                        "process_peak_rss_kib": max((p["process_peak_rss_kib"] for p in polls), default=None)}
    return out


def offline(path, work, trust, restart_after):
    config = read(CONFIG)
    verify_runtime_directory(work, config)
    model, policy = load_bundle(config, trust)
    source = FileSource(path)
    binding = {"schema": "offline-benchmark", "source": str(source.path), "start": "beginning",
               "config_sha256": lc.file_sha(CONFIG)}
    limit = 32 * 1024
    processor = Processor(config, model, policy)
    batch_times, restart_witness = [], False
    start, cpu = perf_counter_ns(), process_time()
    while True:
        before = perf_counter_ns()
        result = consume(source, work, binding, processor, limit, config["output_limit_bytes"])
        batch_times.append((perf_counter_ns() - before) / 1e6)
        if restart_after and len(batch_times) == restart_after:
            processor = Processor(config, model, policy)
            restart_witness = True
        if result["pending"] == 0:
            break
        if not result["consumed"]:
            raise ValueError("Offline benchmark requires complete lines below the batch size")
    seconds = (perf_counter_ns() - start) / 1e9
    summary = summarize(work)
    with path.open("rb") as stream:
        total = sum(line.endswith(b"\n") for line in stream)
    summary["offline"] = {"source_complete_records": total, "record_count_discrepancy": total - summary["rows"],
                          "polls": len(batch_times), "poll_wall": distribution(batch_times),
                          "seconds_including_reads_scoring_and_commits": seconds,
                          "throughput_alerts_per_second": total / seconds, "cpu_seconds": process_time() - cpu,
                          "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                          "restart_from_checkpoint_exercised": restart_witness,
                          "manager_clock_proxy_meaning": "Historical capture age; not live latency"}
    if total != summary["rows"]:
        raise ValueError("Offline source-to-output row counts differ")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    for name in ("offline", "summarize"):
        command = subs.add_parser(name)
        command.add_argument("--work", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
        if name == "offline":
            command.add_argument("--file", type=Path, required=True)
            command.add_argument("--trust-model", action="store_true")
            command.add_argument("--restart-after", type=int, default=2)
        else:
            command.add_argument("--poll-log", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "offline":
        if args.work.exists() or args.file.resolve().is_relative_to(args.work.resolve()):
            parser.error("Offline benchmark needs a new dedicated work directory")
        result = offline(args.file, args.work, args.trust_model, args.restart_after)
    else:
        result = summarize(args.work, args.poll_log)
    lc.write_doc(args.output, result)


if __name__ == "__main__":
    main()

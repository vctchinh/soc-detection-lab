"""Exercise the real shadow reader against an incrementally appended fixture."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
from time import perf_counter

from alert_experiment import json_rows
from siem_priority.alert_behavior import NETWORK
from siem_priority.alert_shadow import ExperimentalObservation, load_registry
from siem_priority.collection import digest, write_json
from siem_priority.if_cli import DEFAULT_CONFIG
from siem_priority.if_evaluation import percentiles
from siem_priority.pilot import stage
from siem_priority.quality_model import load_quality
from siem_priority.reference import read_config
from siem_priority.shadow import poll, queue


def emit(path, rows):
    with path.open("ab") as stream:
        for row in rows:
            stream.write(line(row))


def line(row):
    return (json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n").encode()


def iso(seconds):
    return (datetime(2026, 12, 8, tzinfo=timezone.utc) + timedelta(seconds=seconds)).isoformat()


def fixture(original, n, seconds, protocol="TCP"):
    # Synthetic id and time isolate replay cases. The input envelope retains captured structure.
    data = original["data"]
    flow = {**data.get("flow", {}), "start": iso(seconds - 0.2)}
    return original | {"timestamp": iso(seconds + 0.1), "id": f"shadow-fixture-{n}", "data": data | {
        "timestamp": iso(seconds), "flow": flow, "flow_id": 1000000 + n, "proto": protocol}}


def runner(registry, candidate, path, work, config, label, cap=64):
    prepared = ExperimentalObservation(label, config["hybrid"], registry)
    marks = {key: value[2] for key, value in registry.items()}
    report = poll(path, work, label, None, config, processor=prepared, bundle_fingerprint={
        "candidate": candidate, "registry": marks}, limit=cap)
    return report, prepared.inference_ms


def journal(work):
    return [row for _, row in json_rows(work / "rank-input.jsonl")]


def regression(output, original, registries, config):
    work, path = output / "incremental", output / "incremental-fixture.jsonl"
    valid = fixture(original, 1, 301)
    encoded = line(valid)
    path.write_bytes(encoded[:len(encoded) // 2])
    fit = registries["context"]
    results = [runner(fit, "context", path, work, config, "incremental")[0]]
    assert results[-1]["consumed"] == 0
    with path.open("ab") as stream:
        stream.write(encoded[len(encoded) // 2:])
    expected = digest(path)
    results.append(runner(fit, "context", path, work, config, "incremental")[0])
    assert results[-1]["statuses"] == {"scored": 1} and digest(path) == expected
    results.append(runner(fit, "context", path, work, config, "incremental")[0])
    assert results[-1]["consumed"] == 0

    native = {"id": "shadow-unavailable", "timestamp": iso(400), "agent": {"id": "001"},
              "location": "/var/log/auth.log", "rule": {"level": 14},
              "full_log": "Dec 8 00:06:40 h sshd[1]: Accepted password for operator from 192.0.2.1 port 1234"}
    # Pending old inode content is drained before the new inode. Repeat exact EVE identity across the rename.
    emit(path, [valid, native])
    rotated = path.with_suffix(".old")
    path.rename(rotated)
    emit(path, [valid, fixture(original, 2, 401, "ICMP"), fixture(original, 3, 402)])
    checksums = {p.name: digest(p) for p in (path, rotated)}
    results.append(runner(fit, "context", path, work, config, "incremental")[0])
    assert results[-1]["statuses"] == {"duplicate": 2, "model_unavailable": 1, "unsupported": 1, "scored": 1}
    assert checksums == {p.name: digest(p) for p in (path, rotated)}
    rows = journal(work)
    assert len(rows) == 6
    ranking = queue(work / "rank-input.jsonl", "hybrid_priority_score", 6)
    assert ranking[0]["alert_ref"] == "shadow-unavailable" and ranking[0]["queue_lane"] == "wazuh_high_severity"
    assert ranking[0]["hybrid_priority_score"] is None
    assert sum(row["hybrid_priority_score"] is not None for row in ranking) == 2
    write_json(work / "top-queue.json", ranking)

    late_source, late_work = output / "late-fixture.jsonl", output / "late"
    emit(late_source, [fixture(original, 11, 0), fixture(original, 12, 301), fixture(original, 13, 300)])
    runner(registries["context_history"], "context_history", late_source, late_work, config, "late")
    late = journal(late_work)
    assert [row["score_status"] for row in late] == ["insufficient_evidence", "scored", "insufficient_evidence"]
    assert late[-1]["reason"] == "history_late" and late[-1]["normalized_anomaly_score"] is None
    return {"polls": results, "late_reasons": [row["reason"] for row in late], "fixture_source_checksums": checksums}


def throughput(output, templates, registry, config, name):
    source, work = output / f"sustained-{name}-fixture.jsonl", output / f"sustained-{name}"
    batch, number, elapsed = 32, 512, 0.0
    times, rounds = [], []
    for pos in range(0, number, batch):
        emit(source, (fixture(templates[i % len(templates)], 2000 + i, 1000 + i) for i in range(pos, pos + batch)))
        tick = perf_counter()
        tally, benchmark = runner(registry, "context", source, work, config, f"throughput-{name}", batch)
        elapsed += perf_counter() - tick
        assert tally["consumed"] == batch and tally["statuses"] == {"scored": batch}
        times.extend(benchmark)
        rounds.append(tally["consumed"])
    last, _ = runner(registry, "context", source, work, config, f"throughput-{name}", batch)
    assert last["consumed"] == 0 and len(journal(work)) == number
    return {"source_type": "synthetic appends of saved Wazuh alert envelopes with distinct ids/times; no traffic generated",
            "alerts": number, "batches": rounds, "wall_seconds_in_poll": elapsed, "alerts_per_second": number / elapsed,
            "scoring_ms": percentiles(times), "includes": "parse, history, model, journal and durable checkpoint, one worker"}


def live_probe(path, output, registry, config):
    proc = subprocess.run(["systemctl", "show", "wazuh-manager", "-p", "LoadState", "-p", "ActiveState"],
                          capture_output=True, text=True, check=False)
    if not os.access(path, os.R_OK):
        return {"state": "BLOCKED", "manager_unit": proc.stdout.splitlines(), "readable": False,
                "docker_command_available": shutil.which("docker") is not None, "source": str(path)}
    result, _ = runner(registry, "context", path, output / "manager_live", config, "manager-live")
    return {"state": "live_file_bounded_poll", "source": str(path), "readable": True, "result": result}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("baseline", "template", "output"):
        p.add_argument("--" + key, type=Path, required=True)
    p.add_argument("--live", type=Path, default=Path("/var/ossec/logs/alerts/alerts.json"))
    p.add_argument("--quality", type=Path)
    args = p.parse_args()
    config = read_config(DEFAULT_CONFIG)
    registries = {candidate: load_registry(args.baseline / "models", candidate, config["hybrid"], True)
                  for candidate in ("context", "context_history")}
    samples = [rec for _, rec in json_rows(args.template) if rec and rec.get("data", {}).get("proto", "").casefold() == "tcp"]
    if not samples:
        raise ValueError("expected saved Wazuh TCP alert envelopes")
    with stage(args.output) as output:
        record = {"template_sha256": digest(args.template), "checks": regression(output, samples[0], registries, config),
                  "throughput": {"baseline": throughput(output, samples, registries["context"], config, "baseline")},
                  "manager_feed": live_probe(args.live, output, registries["context"], config)}
        if args.quality:
            choice = load_quality(args.quality, hybrid=config["hybrid"], trust=True)
            record["throughput"]["quality_C"] = throughput(
                output, samples, registries["context"] | {NETWORK: choice}, config, "quality-C")
        write_json(output / "shadow_verification.json", record)


if __name__ == "__main__":
    main()

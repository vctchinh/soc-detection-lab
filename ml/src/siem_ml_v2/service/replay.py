"""Train-only Wazuh replay against the file sink and a loopback Bulk receiver."""
import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from random import Random
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time

import joblib
from threadpoolctl import threadpool_limits

from siem_ml.alerts import adapt, unwrap
from siem_ml.common import read_json
from siem_ml.datasets import _records, verify_file
from ..behavior.engine import BehaviorEngine
from ..behavior.features import vectorize
from ..behavior.model import SingleAlertScorer
from ..train import sha256 as file_sha256
from .main import DEFAULT_BATCH, quantiles
from .pipeline import FULL_FEATURE_SET, PipelineState, behavioral_features, score_one
from .reorder import ReorderBuffer
from .storage import export_database, scratch_path


@dataclass(frozen=True, slots=True)
class Input:
    ordinal: int
    doc_id: str
    clock: float
    line: bytes


def inputs(root, scenario):
    split = read_json(Path("ml/configs/training.json"))["split"]["train"]
    if scenario not in split:
        raise ValueError("G4 replay requires train data")
    member = f"ait_ads/{scenario}_wazuh.json"
    spec = read_json(Path("ml/configs/datasets.json"))["ait_ads_v1"]["files"][member]
    verify_file(root, member, spec)
    seen, ids, counts, rows = set(), set(), Counter(), []
    for ordinal, value, _ in _records(root / member):
        record = dict(unwrap(value))
        try:
            alert = adapt(record, domain="ait", partition=scenario, ordinal=ordinal)
        except ValueError:
            counts["adapter_rejected"] += 1
            continue
        if alert.dedup_key in seen:
            counts["canonical_duplicate"] += 1
            continue
        seen.add(alert.dedup_key)
        key = alert.alert_id or alert.dedup_key.hex()
        if key in ids:
            # Distinct AIT events can share a source ID. Give only collisions a replay-local ID.
            key = f"{key}~{ordinal}"
            counts["replay_id_collisions"] += 1
        ids.add(key)
        record["id"] = key
        record["_ait_ordinal"] = ordinal
        rows.append(Input(ordinal, key, alert.available_at, json.dumps(record).encode() + b"\n"))
    return rows, dict(counts)


def reorder_inputs(rows, seed=1729):
    rows = list(rows)
    rng = Random(seed)
    index = 0
    swaps = 0
    while index + 1 < len(rows):
        left, right = rows[index:index + 2]
        if 0 < right.clock - left.clock <= 5 and rng.random() < 0.25:
            rows[index:index + 2] = right, left
            swaps += 1
            index += 1
        index += 1
    return rows, swaps


class BulkMock:
    def __init__(self, rates=(0.012, 0.008, 0.004)):
        if any(not 0 <= rate <= 1 for rate in rates) or sum(rates) > 1:
            raise ValueError("invalid mock fault rates")
        self.rates = rates
        self.received, self.reply = Counter(), Counter()
        self.alerts, self.incidents = {}, {}
        self.dead_alert_ids = set()
        self.stale_updates = 0

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def do_POST(handler):
                if handler.path != "/_bulk":
                    handler.send_error(404)
                    return
                lines = handler.rfile.read(int(handler.headers["Content-Length"])).splitlines()
                items = []
                for header, payload in zip(lines[::2], lines[1::2]):
                    op, meta = next(iter(json.loads(header).items()))
                    identity = meta["_id"]
                    body = json.loads(payload)
                    code = self.apply(op, identity, body)
                    items.append({op: {"status": code}})
                encoded = json.dumps({"items": items}).encode()
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(encoded)))
                handler.end_headers()
                try:
                    handler.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def apply(self, op, identity, body):
        version = body["doc"]["members"] if op == "update" else None
        key = op, identity, version
        value = int.from_bytes(sha256(f"1729:{key}".encode()).digest()[:8], "big") / 2**64
        self.received[key] += 1
        rate429, rate500, rate400 = self.rates
        if op == "index" and value >= 1 - rate400:
            code = 400
            self.dead_alert_ids.add(identity)
        elif self.received[key] == 1 and value < rate429:
            code = 429
        elif self.received[key] == 1 and value < rate429 + rate500:
            code = 500
        else:
            code = 200
            if op == "index":
                self.alerts[identity] = body
            else:
                assert body["doc_as_upsert"]
                old = self.incidents.get(identity)
                self.stale_updates += old is not None and version < old["members"]
                self.incidents[identity] = body["doc"]
        self.reply[code] += 1
        return code


def _stable(document):
    return {key: value for key, value in document.items() if key != "scored_at"}


def _digest(alerts, incidents):
    digest = sha256()
    for group in (alerts, incidents):
        for key, document in sorted(group.items()):
            digest.update(json.dumps((key, _stable(document)), sort_keys=True, allow_nan=False).encode() + b"\n")
    return digest.hexdigest()


def read_files(directory):
    alerts, incidents = {}, {}
    for path in directory.glob("*.jsonl"):
        target = incidents if path.stem == "wazuh-ai-incidents" else alerts
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                item = json.loads(line)
                if item["_id"] in target:
                    raise RuntimeError("duplicate external document ID")
                target[item["_id"]] = item["_source"]
    return alerts, incidents


def _position(path):
    if not path.exists():
        return None
    with sqlite3.connect(path, timeout=3) as db:
        try:
            row = db.execute("SELECT sequence,position FROM batches ORDER BY sequence DESC LIMIT 1").fetchone()
            return (row[0], json.loads(row[1])) if row else None
        except sqlite3.OperationalError as exc:
            if "no such table" not in str(exc):
                raise
            return None


def drive(rows, model, scenario, directory, sink_dir, *, mock=None, faults=False, rotate_every=8192,
          speed=0, crash_count=3, batch_size=DEFAULT_BATCH, export=False, session_selection=None):
    directory.mkdir(mode=0o700)
    alert_path, done, ready = (directory / name for name in ("alerts.json", "done", "ready.json"))
    alert_path.touch()
    stats_path, cfg_path, log = (directory / name for name in ("metrics.json", "config.json", "service.log"))
    db_path = directory / "service.sqlite"
    config = dict(alerts=str(alert_path), model=str(model.resolve()), scratch_dir=str(directory),
                  sink="indexer" if mock else "file", sink_dir=str(sink_dir), namespace=scenario,
                  domain="ait", done_file=str(done), ready_file=str(ready), metrics=str(stats_path),
                  batch_size=batch_size, shutdown_grace_s=30, file_publish_interval_s=3600)
    if session_selection is not None:
        config.update(configuration="G", selection=str(session_selection.resolve()))
        config.pop("model")
    cfg_path.write_text(json.dumps(config), encoding="utf-8")
    env = os.environ.copy()
    if mock:
        for key in tuple(env):
            if key.startswith("WAZUH_INDEXER_"):
                env.pop(key)
        env["WAZUH_INDEXER_URL"] = mock.url
    process = None
    recovery, injected = [], Counter()
    started = time.monotonic()
    rng = Random(1729)
    crash_window = range(max(2, len(rows) // batch_size // 8), max(3, len(rows) // batch_size * 7 // 8))
    points = iter(sorted(rng.sample(crash_window, min(crash_count, len(crash_window))))
                  if faults and len(rows) > batch_size * 4 else [])
    next_crash = next(points, None)

    def wait_until(condition, timeout=600):
        deadline = time.monotonic() + timeout
        while not condition():
            if process is not None and process.poll() is not None:
                raise RuntimeError(f"service exited early ({process.returncode})")
            if time.monotonic() >= deadline:
                raise TimeoutError("replay service made insufficient progress")
            time.sleep(0.01)

    def start():
        nonlocal process
        ready.unlink(missing_ok=True)
        before = time.monotonic()
        with log.open("ab") as stream:
            command = [sys.executable, "-B", "-m", "siem_ml_v2.service.main", "--config", str(cfg_path)]
            if mock is not None and session_selection is not None:
                command.append("--insecure-lab")
            process = subprocess.Popen(command, env=env, stdout=stream, stderr=stream)
        wait_until(ready.exists, timeout=20)
        return time.monotonic() - before

    def checkpoint_caught_up():
        stat = alert_path.stat()
        record = _position(db_path)
        return record is not None and record[1]["inode"] == stat.st_ino and record[1]["offset"] == stat.st_size

    def maybe_crash():
        nonlocal next_crash
        if next_crash is None:
            return
        record = _position(db_path)
        if record and record[0] >= next_crash:
            process.kill()  # SIGKILL, bypass graceful checkpoint
            process.wait(timeout=10)
            recovery.append(start())
            injected["sigkill"] += 1
            next_crash = next(points, None)

    def reap():
        deadline = time.monotonic() + 600
        while process.poll() is None:
            maybe_crash()
            if time.monotonic() >= deadline:
                raise TimeoutError("replay service did not stop")
            time.sleep(0.02)
        if process.returncode:
            raise RuntimeError(f"service failed ({process.returncode})")

    def wait_for_catchup():
        def progresses():
            maybe_crash()
            return checkpoint_caught_up()
        wait_until(progresses)

    def wait_for_current_inode():
        def progresses():
            maybe_crash()
            record = _position(db_path)
            return record is not None and record[1]["inode"] == alert_path.stat().st_ino
        wait_until(progresses)

    try:
        if not faults and speed == 0:
            with alert_path.open("ab") as stream:
                for row in rows:
                    stream.write(row.line)
            done.touch()
            start()
        else:
            start()
            step = rotate_every if faults else 2048
            prev = rows[0].clock
            for offset in range(0, len(rows), step):
                group = rows[offset:offset + step]
                if faults and offset:
                    if offset == step * 2:
                        wait_for_catchup()
                        with alert_path.open("wb"):
                            pass
                        injected["truncation"] += 1
                        wait_for_catchup()
                    else:
                        wait_for_current_inode()
                        alert_path.rename(directory / f"alerts.json.{offset:09}")
                        alert_path.touch()
                        injected["rotation"] += 1
                with alert_path.open("ab") as stream:
                    for i, row in enumerate(group):
                        if speed:
                            time.sleep(max(0, row.clock - prev) / speed)
                        prev = row.clock
                        if faults and i == 1:
                            cut = len(row.line) // 2
                            stream.write(row.line[:cut])
                            stream.flush()
                            time.sleep(0.003)
                            stream.write(row.line[cut:])
                            injected["partial"] += 1
                        else:
                            stream.write(row.line)
                        if faults and i % 997 == 0:
                            stream.write(row.line)
                            injected["duplicate"] += 1
                        if faults and i == 2:
                            stream.write(b"{broken}\n" + b"x" * (1024 * 1024 + 32) + b"\n")
                            injected["invalid"] += 1
                            injected["oversized"] += 1
                        if i % 256 == 0:
                            stream.flush()
                            maybe_crash()
            if faults:
                wait_for_catchup()
                while next_crash is not None:
                    previous = next_crash
                    maybe_crash()
                    if previous == next_crash:
                        break
            done.touch()
        reap()
        report = read_json(stats_path)
        elapsed = time.monotonic() - started
        report.update(driver_seconds=elapsed, driver_alerts_per_s=len(rows) / elapsed,
                      injected=dict(injected), restart_seconds=recovery)
        with sqlite3.connect(db_path) as db:
            report["dead_letters"] = [{"id": key, "reason": error} for key, error in db.execute(
                "SELECT target_id,last_error FROM outbox WHERE state='dead_letter' ORDER BY target_id")]
            first, last = db.execute("""
                SELECT min(read_at),max(committed_at) FROM outbox JOIN batch_times ON batch=sequence
                WHERE operation='index'
            """).fetchone()
            report["read_window_alerts_per_s"] = len(rows) / (last - first) if first is not None and last > first else 0
            if export:
                started_export = time.monotonic()
                asset = sink_dir / "outbox.sqlite"
                export_database(db, asset)
                report["sqlite"] = dict(sha256=file_sha256(asset), export_seconds=time.monotonic() - started_export)
        return report
    except Exception:
        if log.exists():
            # The service emits status codes and local exceptions, never request headers or bodies.
            sys.stderr.write(log.read_text(encoding="utf-8", errors="replace")[-6000:])
        raise
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def reference(rows, bundle, version, scenario, *, delay=0):
    state = PipelineState(SingleAlertScorer(bundle), bundle["scale"], version, namespace=scenario)
    reorder = ReorderBuffer(delay)
    clocks, vectors, alerts, incidents, added = {}, {}, {}, {}, []
    start = rows[0].clock
    now = 0.0

    def collect(ready, clock):
        for item, arrival in ready:
            result = score_one(item, state)
            key = result.doc_id
            alerts[key] = result.alert
            incidents[result.incident["campaign_id"]] = result.incident
            vectors[key] = sha256(json.dumps(result.vector, sort_keys=True).encode()).digest()
            clocks[key] = result.raw_anomaly
            added.append((clock - arrival) * 1000)

    for i, row in enumerate(rows, 1):
        alert = adapt(json.loads(row.line), domain="ait", partition=scenario, ordinal=row.ordinal)
        now = max(now, row.clock - start) + 0.000001
        collect(reorder.ready(now), now)
        collect(reorder.push((alert, now), alert.available_at, now), now)
        if i % 256 == 0:
            state.prune()
    if reorder.queue:
        collect(reorder.ready(now + delay), now + delay)
        collect(reorder.flush(), now + delay)
    return alerts, incidents, vectors, clocks, dict(late=sum(row["late"] for row in alerts.values()),
                                                       added_latency_ms=quantiles(added), forced=reorder.forced,
                                                       alerts=len(alerts))


def reorder_diagnostic(rows, scenario, delay):
    """Measure buffering with a virtual timer, including idle periods between arrivals."""
    engine = BehaviorEngine()
    buffer = ReorderBuffer(delay)
    vectors = {}
    added = []

    def consume(ready, now):
        for alert, read_at in ready:
            _, raw, _ = behavioral_features(alert, engine)
            vector = vectorize(raw, FULL_FEATURE_SET)
            vectors[alert.alert_id] = sha256(json.dumps(vector, sort_keys=True).encode()).digest()
            added.append((now - read_at) * 1000)

    def expire_before(now):
        while buffer.deadlines and buffer.deadlines[0][0] <= now:
            deadline = buffer.deadlines[0][0]
            consume(buffer.ready(deadline), deadline)

    start = rows[0].clock
    now = 0.0
    for row in rows:
        alert = adapt(json.loads(row.line), domain="ait", partition=scenario, ordinal=row.ordinal)
        now = max(now + 0.000001, row.clock - start)
        expire_before(now)
        consume(buffer.push((alert, now), alert.available_at, now), now)
    expire_before(float("inf"))
    return vectors, dict(late=engine.stats["late"], added_latency_ms=quantiles(added),
                         forced=buffer.forced, alerts=len(vectors), clock="virtual_arrival_with_idle_deadlines")


def check_score_database(rows, alerts, incidents, score_db, variant):
    with sqlite3.connect(score_db.resolve().as_uri() + "?mode=ro", uri=True) as db:
        offline = {seq: (key, severity, behavior, anomaly, priority) for seq, key, severity, behavior, anomaly, priority
                   in db.execute("""
                       SELECT arrival_seq,campaign_id,rule_severity,behavior_score,anomaly_score,investigation_priority
                       FROM alerts JOIN anomaly_scores USING(arrival_seq) JOIN priorities USING(arrival_seq,variant)
                       WHERE configuration='D' AND fusion='noisy_or' AND variant=?
                   """, (variant,))}
        offline_incidents = {key: (members, first, last, priority) for key, members, first, last, priority in db.execute("""
            SELECT campaign_id,members,first_clock,last_clock,investigation_priority
            FROM campaigns JOIN campaign_priorities USING(campaign_id)
            WHERE configuration='D' AND fusion='noisy_or' AND variant=?
        """, (variant,))}
        offline_anomaly = dict(db.execute("""
            SELECT campaign_id,max(anomaly_score) FROM anomaly_scores JOIN alerts USING(arrival_seq)
            WHERE variant=? GROUP BY campaign_id
        """, (variant,)))
    from datetime import datetime
    result = 0
    incident_equal = 0
    for row in rows:
        if row.doc_id in alerts:
            alert = alerts[row.doc_id]
            key = int(alert["campaign_id"].rsplit(":", 1)[-1])
            result += offline.get(row.ordinal) == (
                key, *(alert[field] for field in ("rule_severity", "behavior_score", "anomaly_score",
                                                "investigation_priority")))
    for key, record in incidents.items():
        number = int(key.rsplit(":", 1)[-1])
        seen = [datetime.fromisoformat(record[field]).timestamp() for field in ("first_seen", "last_seen")]
        incident_equal += offline_incidents.get(number) == (record["members"], *seen, record["max_priority"]) and (
                          offline_anomaly.get(number) == record["max_anomaly"])
    return dict(expected_alerts=len(offline), matching_alerts=result,
                expected_incidents=len(offline_incidents), matching_incidents=incident_equal)


def run(args):
    if args.out.exists():
        raise ValueError("replay output exists")
    rows, input_stats = inputs(args.data_root, args.scenario)
    if not rows:
        raise ValueError("no canonical replay input")
    bundle = joblib.load(args.model)
    sha = file_sha256(args.model)
    args.out.mkdir(parents=True)
    with TemporaryDirectory(prefix=args.out.name + "-", dir=scratch_path()) as tmp:
        scratch = Path(tmp)
        baseline_dir, fault_dir = args.out / "file_baseline", args.out / "file_faults"
        baseline = drive(rows, args.model, args.scenario, scratch / "baseline", baseline_dir,
                         speed=args.speed, batch_size=args.batch_size, export=True)
        base_alerts, base_incidents = read_files(baseline_dir)
        offline_copy = scratch / "offline.sqlite"
        shutil.copyfile(args.offline, offline_copy)
        parity = check_score_database(rows, base_alerts, base_incidents, offline_copy, bundle["feature_set"])
        print(f"File baseline complete, parity {parity['matching_alerts']}/{len(rows)}", flush=True)
        base_digest = _digest(base_alerts, base_incidents)
        del base_alerts, base_incidents

        changed, swaps = reorder_inputs(rows) if args.out_of_order else (rows, 0)
        reports = {}
        reference_alerts, reference_incidents, base_vectors, _, reports[0] = reference(
            changed, bundle, sha, args.scenario)
        for delay in (2, 5):
            vectors, report = reorder_diagnostic(changed, args.scenario, delay)
            report["features_changed_vs_no_buffer"] = sum(base_vectors.get(k) != v for k, v in vectors.items())
            reports[delay] = report
        reference_digest = _digest(reference_alerts, reference_incidents)
        fault_report = drive(changed, args.model, args.scenario, scratch / "fault_file", fault_dir,
                             faults=args.faults, rotate_every=args.rotate_every, speed=args.speed,
                             crash_count=args.crash_count, batch_size=args.batch_size, export=True)
        fault_alerts, fault_incidents = read_files(fault_dir)
        file_digest = _digest(fault_alerts, fault_incidents)
        print(f"File fault replay complete, {len(fault_alerts)} alerts", flush=True)
        del fault_alerts, fault_incidents
        http_dir = args.out / "http_mock"
        http_dir.mkdir()
        with BulkMock(tuple(args.bulk_rates)) as mock:
            http_report = drive(changed, args.model, args.scenario, scratch / "fault_http", http_dir,
                                mock=mock, faults=args.faults, rotate_every=args.rotate_every,
                                speed=args.speed, crash_count=args.crash_count, batch_size=args.batch_size, export=True)
            dead = {item["id"] for item in http_report["dead_letters"]}
            http_report.update(http_status=dict(mock.reply), alerts=len(mock.alerts), incidents=len(mock.incidents),
                               intentional_dead_only=dead == mock.dead_alert_ids
                               and all(item["reason"] == "HTTP 400" for item in http_report["dead_letters"]),
                               missing_unexpected=len(set(reference_alerts) - set(mock.alerts) - dead),
                               matching_alerts=sum(_stable(value) == reference_alerts.get(key)
                                                   for key, value in mock.alerts.items()),
                               incidents_equal=mock.incidents == reference_incidents, stale_updates=mock.stale_updates,
                               sha256=_digest(mock.alerts, mock.incidents))
            for name, documents in (("alerts", mock.alerts), ("incidents", mock.incidents)):
                with (http_dir / f"{name}.jsonl").open("w", encoding="utf-8") as stream:
                    for key, value in sorted(documents.items()):
                        stream.write(json.dumps({"_id": key, "_source": value}) + "\n")
        report = dict(scenario=args.scenario, alerts=len(rows), input=input_stats, batch_size=args.batch_size,
                      offline_parity=parity, file_baseline=baseline | {"sha256": base_digest},
                      file_faults=fault_report | {"sha256": file_digest, "matches_uninterrupted": file_digest == reference_digest},
                      http_mock=http_report, expected_fault_stream_sha256=reference_digest,
                      reorder=reports, out_of_order_swaps=swaps)
    (args.out / "g4_replay.json").write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("offline_parity", "reorder", "out_of_order_swaps")}, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--model", type=Path)
    parser.add_argument("--offline", type=Path)
    parser.add_argument("--configuration", choices=("D", "G"), default="D")
    parser.add_argument("--selection", type=Path)
    parser.add_argument("--scenario", default="wardbeck")
    parser.add_argument("--speed", type=float, default=0, help="0 means unpaced")
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH)
    parser.add_argument("--rotate-every", type=int, default=8192)
    parser.add_argument("--crash-count", type=int, default=3)
    parser.add_argument("--bulk-rates", type=float, nargs=3, default=(0.012, 0.008, 0.004), metavar=("P429", "P500", "P400"))
    parser.add_argument("--faults", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--out-of-order", action=argparse.BooleanOptionalAction, default=True)
    args = parser.parse_args(argv)
    if args.speed < 0 or args.rotate_every < 1 or args.crash_count < 0 or args.batch_size < 1:
        parser.error("invalid replay settings")
    with threadpool_limits(limits=1):
        if args.configuration == "G":
            if args.selection is None:
                parser.error("G replay requires --selection")
            from .session_replay import run_g
            run_g(args)
        else:
            if args.model is None or args.offline is None:
                parser.error("D replay requires --model and --offline")
            run(args)


if __name__ == "__main__":
    main()

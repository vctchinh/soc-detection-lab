"""Train-only G replay with independent offline ranking and loopback Bulk."""
from contextlib import closing
from datetime import datetime
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from siem_ml.alerts import adapt
from .. import ait_session_dev as offline
from .replay import BulkMock, _digest, drive, inputs, read_files, reorder_inputs
from .session_pipeline import load_session_pipeline
from .storage import atomic_write, scratch_path


def offline_reference(rows, scenario, pipeline, path):
    arrivals = (adapt(json.loads(row.line), domain="ait", partition=scenario, ordinal=row.ordinal) for row in rows)
    with closing(sqlite3.connect(path)) as db:
        db.executescript(offline.prior.SCHEMA + offline.SESSION_SCHEMA)
        offline.score_scenario(db, None, scenario, None, (scenario,), None, pipeline.scorer,
                               pipeline.scale, 0, False, arrivals=arrivals)
        offline.rank(db, (scenario,))
        alerts = {row.ordinal: row.doc_id for row in rows}
        scores = {
            alerts[seq]: (anomaly, f"{scenario}:{campaign:020d}")
            for seq, anomaly, campaign in db.execute(
                "SELECT arrival_seq,session_anomaly,campaign_id FROM session_scores JOIN alerts USING(scenario,arrival_seq)")
        }
        ranking = [f"{scenario}:{key:020d}" for key, in db.execute(
            "SELECT campaign_id FROM rankings WHERE candidate='G' ORDER BY rank")]
        incidents = {
            f"{scenario}:{key:020d}": (members, round(severity * 16 / 100), anomaly)
            for key, members, severity, anomaly in db.execute(
                "SELECT campaign_id,members,severity,anomaly FROM campaigns JOIN campaign_sessions USING(campaign_id)")
        }
    return scores, ranking, incidents


def sort_incidents(incidents):
    return sorted(incidents, key=lambda key: (-incidents[key]["ai"]["priority_key"],
                                             -incidents[key]["session_anomaly_max"],
                                             datetime.fromisoformat(incidents[key]["first_seen"]), key))


def parity(alerts, incidents, reference, dead=()):
    scores, ranking, expected = reference
    matched = sum((doc["session_anomaly"], doc["campaign_id"]) == scores.get(key) for key, doc in alerts.items())
    same_incidents = sum((doc["members"], doc["severity_max"], doc["session_anomaly_max"]) == expected.get(key)
                         for key, doc in incidents.items())
    return dict(alerts=len(alerts), incident_count=len(incidents), matched_alerts=matched,
                matched_incidents=same_incidents, ranking_matches=sort_incidents(incidents) == ranking,
                no_unexpected_missing=set(alerts) | set(dead) == set(scores),
                sha256=_digest(alerts, incidents))


def run_g(args):
    if args.out.exists():
        raise ValueError("replay output exists")
    pipeline = load_session_pipeline(args.selection, args.scenario)
    rows, counts = inputs(args.data_root, args.scenario)
    if args.out_of_order:
        rows, swaps = reorder_inputs(rows)
    else:
        swaps = 0
    args.out.mkdir(parents=True)
    with TemporaryDirectory(prefix="g7-replay-", dir=scratch_path()) as path:
        root = Path(path)
        reference = offline_reference(rows, args.scenario, pipeline, root / "reference.sqlite")
        results = {}
        for mode in ("file", "http"):
            destination = args.out / mode
            destination.mkdir()
            if mode == "http":
                with BulkMock(tuple(args.bulk_rates)) as mock:
                    info = drive(rows, args.selection, args.scenario, root / mode, destination, mock=mock,
                                 faults=args.faults, rotate_every=args.rotate_every, speed=args.speed,
                                 crash_count=args.crash_count, batch_size=args.batch_size,
                                 session_selection=args.selection, export=True)
                    dead = {entry["id"] for entry in info["dead_letters"]}
                    info.update(parity(mock.alerts, mock.incidents, reference, dead),
                                http_status=dict(mock.reply), stale_updates=mock.stale_updates,
                                intentional_dead_only=dead == mock.dead_alert_ids
                                and all(d["reason"] == "HTTP 400" for d in info["dead_letters"]))
            else:
                info = drive(rows, args.selection, args.scenario, root / mode, destination,
                             faults=args.faults, rotate_every=args.rotate_every, speed=args.speed,
                             crash_count=args.crash_count, batch_size=args.batch_size,
                             session_selection=args.selection, export=True)
                info.update(parity(*read_files(destination), reference))
            results[mode] = info
            print(f"{mode}: {info['matched_alerts']}/{info['alerts']} alert scores, "
                  f"{info['matched_incidents']}/{info['incident_count']} incidents, ranking={info['ranking_matches']}",
                  flush=True)
    report = dict(configuration="G", scenario=args.scenario, expected_alerts=len(rows), input=counts,
                  expected_incidents=len(reference[2]), swapped_pairs=swaps, results=results)
    atomic_write(args.out / "g7_replay.json", json.dumps(report, indent=2, allow_nan=False).encode())
    if any(not info["ranking_matches"] or not info["no_unexpected_missing"]
           or info["alerts"] != info["matched_alerts"] or info["incident_count"] != info["matched_incidents"]
           for info in results.values()) or not results["http"]["intentional_dead_only"]:
        raise RuntimeError("G replay parity failed")

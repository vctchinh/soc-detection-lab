"""Offline replay and shadow for the shared Wazuh ranked queue."""
import argparse
from collections import Counter, OrderedDict
import json
from pathlib import Path

from siem_ml.alerts import object_or_empty, unwrap

from . import shadow
from .anomaly import Observation, prioritize
from .behavior import ALERT, DNS, HTTP, SSH, BehavioralHistory, integer, parse_eve, raw_event, wazuh_route
from .collection import digest, write_json
from .domain_forest import load_scorer
from .if_cli import DEFAULT_CONFIG, load as load_ssh
from .reference import read_config

MAX_SCOPES = 32


class MultiObservation:
    schema = "behavioral-wazuh-shadow-1"

    def __init__(self, partition, config, eve_scorer=None, ssh_scorer=None):
        self.partition = partition
        self.config = config
        self.eve_scorer = eve_scorer
        self.ssh_scorer = ssh_scorer
        self.ssh = Observation(partition)
        self.history = BehavioralHistory()
        self.scopes = OrderedDict()
        self.sequence = 0

    def pack(self, _):
        return {"sequence": self.sequence, "ssh": shadow.pack(self.ssh), "scopes": self.pack_scopes(self.scopes),
                "stats": dict(self.history.stats)}

    @staticmethod
    def pack_scopes(states):
        scopes = []
        for key, state in states.items():
            scopes.append([key, {"start": state.start, "watermark": state.watermark,
                                 "incomplete_until": serial_time(state.incomplete_until),
                                 "recent": list(state.recent), "keys": [
                                     [peer, at, serial_time(cap_until), list(short.events), list(long.events)]
                                     for peer, (at, cap_until, short, long) in state.keys.items()]}])
        return scopes

    def restore(self, doc):
        self.sequence = doc["sequence"]
        self.ssh = shadow.restore(self.partition, doc["ssh"])
        self.history.stats = Counter(doc["stats"])
        self.restore_scopes(self.scopes, doc["scopes"])

    @staticmethod
    def restore_scopes(scopes, packed):
        scopes.clear()
        for key, state in packed:
            history = BehavioralHistory()
            history.start = state["start"]
            history.watermark = state["watermark"]
            history.incomplete_until = restore_time(state["incomplete_until"])
            history.recent = OrderedDict.fromkeys(state["recent"])
            history.keys = OrderedDict((peer, (at, restore_time(cap), shadow.window(short), shadow.window(long)))
                                       for peer, at, cap, short, long in state["keys"])
            scopes[tuple(key)] = history

    def eve_row(self, record, route):
        try:
            payload = unwrap(record)
        except ValueError:
            payload = {}
        rule = object_or_empty(payload.get("rule"))
        alert_ref = payload.get("id")
        row = {"schema": self.schema, "partition": self.partition, "route": route,
               "arrival_seq": self.sequence, "alert_ref": alert_ref if isinstance(alert_ref, str) else None,
               "event_type": None, "wazuh_level": integer(rule.get("level"), 16),
               "correlation_signal": 0, "security_context": "UNKNOWN", "ai_priority": None,
               "raw_anomaly_score": None, "normalized_anomaly_score": None, "score": None,
               "hybrid_priority_score": None, "severity_score": None, "priority_source": None,
               "model_version": None, "calibration_status": "unavailable", "evidence": {},
               "clock_origin": None, "availability_epoch_s": None,
               "score_status": "out_of_scope", "triage_route": "out_of_scope",
               "reason": "fast_representation_requires_preferred_eve" if route == "suricata_fast" else "unsupported_alert"}
        event = parse_eve(record, clock="manager") if route == ALERT else None
        if event is None:
            return row, None
        key = event.route, event.observer, event.scope
        history = self.scopes.pop(key, None)
        if history is None:
            if len(self.scopes) == MAX_SCOPES:
                self.scopes.popitem(last=False)
                self.history.stats["scope_evicted"] += 1
            history = BehavioralHistory()
        previous = history.stats.copy()
        row.update(event_type="suricata_alert", clock_origin=event.clock_origin,
                   availability_epoch_s=event.available_at)
        values, quality = history.observe(event)
        self.history.stats.update(history.stats - previous)
        self.scopes[key] = history
        row["evidence"] = {"history_quality": quality, "event_epoch": event.event_time}
        if quality == "duplicate":
            row.update(score_status="duplicate", triage_route="deduplicated", reason="same_eve_identity")
            return row, None
        row.update(score_status="insufficient_evidence", triage_route="request_evidence", reason=quality)
        if quality in ("late", "missing_entity"):
            return row, None
        return row, (values, quality == "warm", None)

    def process(self, record):
        self.sequence += 1
        route = wazuh_route(record)
        if route == SSH:
            row, sample, _, _ = self.ssh.accept(record)
            row.update(schema=self.schema, route=route if row.get("event_type") else None, arrival_seq=self.sequence)
            return prioritize(row, sample, self.ssh_scorer, self.config)
        row, sample = self.eve_row(record, route)
        return prioritize(row, sample, self.eve_scorer, self.config)


def serial_time(value):
    return None if value == float("-inf") else value


def restore_time(value):
    return float("-inf") if value is None else value


def checked_eve_scorer(path, hybrid, trusted):
    model, metadata = load_scorer(path, trust=trusted)
    if (model.route != ALERT or metadata["clock_policy"] != "wazuh_timestamp_proxy"
            or metadata["observation_semantics"] != "alert-only" or metadata["hybrid"] != hybrid
            or metadata["scope"] != "local-shadow"):
        raise ValueError("Wazuh shadow requires an alert-only local-shadow bundle and matching Manager clock")
    return model


def raw_replay(args):
    scorer, metadata = load_scorer(args.bundle, trust=args.trust_local_artifact)
    clock = {DNS: "dnsmasq_year_utc", HTTP: "apache_access_offset"}.get(scorer.route)
    if not clock or metadata["observation_semantics"] != "raw" or metadata["clock_policy"] != clock:
        raise ValueError("raw replay requires a raw telemetry model")
    if scorer.route == DNS and (args.year is None or not 1 <= args.year <= 9999):
        raise ValueError("DNS raw replay requires the collector year")
    history = BehavioralHistory()
    if args.output.resolve() == args.source.resolve():
        raise ValueError("input and output must differ")
    with args.source.open(encoding="utf-8", errors="replace") as source, args.output.open("x", encoding="utf-8") as output:
        for ordinal, line in enumerate(source, 1):
            event = raw_event(scorer.route, line, args.observer, "raw-file", year=args.year)
            row = {"line": ordinal, "route": scorer.route, "model_version": scorer.version,
                   "score_status": "unsupported", "raw_anomaly_score": None, "normalized_anomaly_score": None}
            if event:
                values, quality = history.observe(event)
                row["score_status"] = quality
                if quality == "warm" or (quality == "history_incomplete" and scorer.candidate == "context"):
                    raw, normalized = scorer.score(values)
                    row.update(score_status="scored", raw_anomaly_score=raw, normalized_anomaly_score=normalized)
            output.write(json.dumps(row, allow_nan=False) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    watcher = commands.add_parser("poll")
    watcher.add_argument("--source", type=Path, required=True)
    watcher.add_argument("--work", type=Path, required=True)
    watcher.add_argument("--partition", required=True)
    watcher.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    watcher.add_argument("--eve-bundle", type=Path)
    watcher.add_argument("--ssh-bundle", type=Path)
    watcher.add_argument("--trust-local-artifact", action="store_true")
    watcher.add_argument("--limit", type=int, default=128)
    replay = commands.add_parser("raw-replay")
    replay.add_argument("--source", type=Path, required=True)
    replay.add_argument("--output", type=Path, required=True)
    replay.add_argument("--bundle", type=Path, required=True)
    replay.add_argument("--observer", required=True)
    replay.add_argument("--year", type=int)
    replay.add_argument("--trust-local-artifact", action="store_true")
    queue = commands.add_parser("queue")
    queue.add_argument("--journal", type=Path, required=True)
    queue.add_argument("--output", type=Path, required=True)
    queue.add_argument("--field", default="hybrid_priority_score")
    queue.add_argument("--top", type=int, default=10)
    args = parser.parse_args()
    if args.command == "raw-replay":
        raw_replay(args)
    elif args.command == "queue":
        write_json(args.output, shadow.queue(args.journal, args.field, args.top))
    else:
        config = read_config(args.config)
        eve = checked_eve_scorer(args.eve_bundle, config["hybrid"], args.trust_local_artifact) if args.eve_bundle else None
        ssh = load_ssh(args.ssh_bundle, config, args.trust_local_artifact) if args.ssh_bundle else None
        checksums = {name: digest(path / "sha256.json") for name, path in (
            ("eve", args.eve_bundle), ("ssh", args.ssh_bundle)) if path}
        processor = MultiObservation(args.partition, config["hybrid"], eve, ssh)
        print(json.dumps(shadow.poll(args.source, args.work, args.partition, None, config,
                                     processor=processor, bundle_fingerprint=checksums, limit=args.limit)))


if __name__ == "__main__":
    main()

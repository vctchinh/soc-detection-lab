"""Checksummed experimental registry and read-only Wazuh shadow runner."""
import argparse
from collections import OrderedDict
import json
from math import isfinite
from pathlib import Path
from time import perf_counter_ns, sleep

from siem_ml.alerts import object_or_empty, timestamp

from . import shadow
from .alert_behavior import CLOCKS, NETWORK, ROUTES, attach_history, model_group, project
from .anomaly import prioritize
from .behavior import BehavioralHistory, integer, vector
from .collection import digest, write_json
from .domain_forest import load_scorer
from .forest import matrix
from .if_cli import DEFAULT_CONFIG
from .multi_shadow import MAX_SCOPES, MultiObservation
from .native_behavior import CONTRACT_VERSION, NATIVE, NATIVE_CLOCK, UNIFIED, native_history, native_projection
from .reference import read_config

EXPERIMENT = "wazuh-alert-experimental-2"
CANDIDATES = ("context", "context_history")


class UnifiedRegistry(dict):
    """Explicit experimental opt-in to the general Host projection."""


class ExperimentalObservation(MultiObservation):
    schema = "experimental-wazuh-alert-shadow-2"

    def __init__(self, partition, config, registry=None, *, general_native=False):
        super().__init__(partition, config)
        self.registry = {} if registry is None else registry
        self.general_native = general_native or isinstance(registry, UnifiedRegistry) or NATIVE in self.registry
        if self.general_native:
            self.schema = UNIFIED
        self.native_scopes = OrderedDict()
        self.inference_ms = []

    def pack(self, observe):
        doc = super().pack(observe)
        if self.general_native:
            doc["native_scopes"] = self.pack_scopes(self.native_scopes)
        return doc

    def restore(self, doc):
        super().restore(doc)
        if self.general_native:
            self.restore_scopes(self.native_scopes, doc["native_scopes"])

    def features(self, record):
        self.sequence += 1
        native = native_projection(record) if self.general_native else None
        if native is None:
            payload, family, event = project(record)
            subtype, native_reason = (event.kind if event else None), None
        else:
            payload, (family, subtype, event, native_reason) = native
        payload = payload or {}
        rule = object_or_empty(payload.get("rule"))
        ref = payload.get("id")
        manager_timestamp = timestamp(payload.get("timestamp"))
        row = {"schema": self.schema, "partition": self.partition, "arrival_seq": self.sequence,
               "event_family": family, "event_type": subtype, "route": event.route if event else None,
               "alert_ref": ref if isinstance(ref, str) else None, "wazuh_level": integer(rule.get("level"), 16),
               "manager_epoch_s": manager_timestamp, "availability_epoch_s": manager_timestamp,
               "feature_clock_epoch_s": event.event_time if event else None,
               "feature_clock_policy": NATIVE_CLOCK if native and event else CLOCKS[event.route] if event else None,
               "severity_score": None, "normalized_anomaly_score": None, "raw_anomaly_score": None,
               "hybrid_priority_score": None, "score": None, "ai_priority": None, "model_version": None,
               "priority_source": None, "calibration_status": "unavailable", "scoring_provenance": None,
               "correlation_signal": 0, "score_status": "out_of_scope", "triage_route": "out_of_scope",
               "reason": "unsupported_event_family_or_invalid_observation"}
        if self.general_native:
            row["alert_provenance"] = {"source": "wazuh_alert", "partition": self.partition,
                                       "arrival_seq": self.sequence, "alert_ref": row["alert_ref"]}
        if native is not None:
            if event is None:
                row.update(reason=native_reason)
                return row, event, None, None, None
            values, quality = native_history(event, self.native_scopes, self.history.stats, MAX_SCOPES)
            row.update(history_status=quality, feature_clock_origin=event.clock_origin)
            if quality == "duplicate":
                row.update(score_status="duplicate", triage_route="deduplicated", reason="same_alert_identity")
            return row, event, values, quality, f"{family}/{subtype}"
        if event is None:
            return row, event, None, None, None
        key = event.route, event.observer, event.scope
        state = self.scopes.pop(key, None)
        if state is None:
            if len(self.scopes) == MAX_SCOPES:
                self.scopes.popitem(last=False)
                self.history.stats["scope_evicted"] += 1
            state = BehavioralHistory()
        before = state.stats.copy()
        values, quality = attach_history(event, state)
        self.history.stats.update(state.stats - before)
        self.scopes[key] = state
        row["history_status"] = quality
        if quality == "duplicate":
            row.update(score_status="duplicate", triage_route="deduplicated", reason="same_alert_identity")
            return row, event, None, quality, None
        group = model_group(event)
        if group is None:
            row.update(score_status="unsupported", triage_route="request_evidence", reason="unsupported_schema_or_entity")
            return row, event, None, quality, None
        return row, event, values, quality, group

    def score_row(self, row, event, values, quality, group):
        if values is None:
            return prioritize(row, None, None, self.config)
        loaded = self.registry.get(event.route)
        if loaded is None:
            row.update(score_status="model_unavailable", triage_route="request_evidence", reason="no_experimental_bundle")
            return prioritize(row, None, None, self.config)
        scorer, meta, fingerprint = loaded
        if group not in meta["supported_groups"]:
            row.update(score_status="unsupported", triage_route="request_evidence", reason="group_outside_fit_calibration_support")
            return prioritize(row, None, None, self.config)
        if scorer.candidate == "context_history" and quality != "warm":
            row.update(score_status="insufficient_evidence", triage_route="request_evidence",
                       reason=("native_" if event.route == NATIVE else "history_") + quality)
            return prioritize(row, None, None, self.config)
        start = perf_counter_ns()
        row = prioritize(row, (values, quality == "warm", None), scorer, self.config)
        self.inference_ms.append((perf_counter_ns() - start) / 1e6)
        if event.route == NATIVE:
            observed = matrix([vector(values, NATIVE, scorer.candidate)])[0]
            row["out_of_reference_features"] = [name for name, value, (lo, hi) in zip(
                meta["columns"], observed, meta["reference_ranges"]) if value < lo or value > hi]
        row["scoring_provenance"] = {"scope": meta["scope"], "bundle_sha256": fingerprint,
                                      "reference_sha256": meta["reference_sha256"], "fit_testbed": meta["fit_testbed"],
                                      "calibration_testbed": meta["calibration_testbed"],
                                      "calibration_semantics": meta["calibration_semantics"]}
        return row

    def process(self, record):
        return self.score_row(*self.features(record))


def load_registry(root, candidate, hybrid, trust=False):
    if candidate not in CANDIDATES:
        raise ValueError("unknown alert candidate")
    doc = json.loads((root / "registry.json").read_text())
    from .generalized import SHADOW_SCHEMA
    if doc["schema"] == SHADOW_SCHEMA:
        from .generalized_shadow import load_generalized_registry
        if candidate != "context":
            raise ValueError("the generalized registry keeps the frozen TCP Context baseline")
        return load_generalized_registry(root, doc, hybrid, trust)
    if doc["schema"] == UNIFIED:
        return load_unified_registry(root, doc, candidate, hybrid, trust)
    return load_legacy_registry(root, doc, candidate, hybrid, trust)


def load_legacy_registry(root, doc, candidate, hybrid, trust):
    if doc["schema"] != EXPERIMENT:
        raise ValueError("invalid experimental registry version")
    result = {}
    for route, entry in doc["trained"].items():
        if route not in ROUTES:
            raise ValueError("invalid alert registry route")
        if candidate not in entry:
            continue
        path = root / route / candidate
        fingerprint = digest(path / "sha256.json")
        if entry[candidate] != fingerprint:
            raise ValueError("experimental bundle checksum mismatch")
        model, meta = load_scorer(path, trust=trust)
        if (model.route != route or model.candidate != candidate or meta["clock_policy"] != CLOCKS[route]
                or meta["observation_semantics"] != "wazuh-alert-only" or meta["hybrid"] != hybrid
                or meta["scope"] != "experimental-wazuh-shadow" or not meta["supported_groups"]
                or meta["reference_sha256"] != doc["reference_sha256"]):
            raise ValueError("bundle incompatible with experimental Wazuh route")
        result[route] = (model, meta, fingerprint)
    return result


def load_unified_registry(root, doc, candidate, hybrid, trust):
    baseline_path = root / doc["network"]["registry"]
    if digest(baseline_path) != doc["network"]["sha256"]:
        raise ValueError("unified registry baseline checksum mismatch")
    baseline = load_legacy_registry(baseline_path.parent, json.loads(baseline_path.read_text()), candidate, hybrid, trust)
    if NETWORK not in baseline:
        raise ValueError("unified registry requires the frozen Network bundle")
    result = UnifiedRegistry({NETWORK: baseline[NETWORK]})
    selected = doc["host"]["selected"]
    if selected is None:
        return result
    if selected not in CANDIDATES:
        raise ValueError("unified registry has an invalid Host candidate")
    entry = doc["host"]["bundles"][selected]
    if entry.get("calibration_admitted") is not True:
        raise ValueError("unified registry Host calibration was not admitted")
    path = root / NATIVE / selected
    if digest(path / "sha256.json") != entry["sha256"]:
        raise ValueError("unified registry Host checksum mismatch")
    if digest(root / "native_training_support.json") != doc["host"]["reference_sha256"]:
        raise ValueError("unified registry Host reference checksum mismatch")
    if digest(root / "native_feature_contract.json") != doc["host"]["contract_sha256"]:
        raise ValueError("unified registry Host contract checksum mismatch")
    model, meta = load_scorer(path, trust=trust)
    ranges = meta.get("reference_ranges", [])
    if (model.route != NATIVE or model.candidate != selected or meta["clock_policy"] != NATIVE_CLOCK
            or meta["observation_semantics"] != "wazuh-alert-only" or meta["hybrid"] != hybrid
            or meta["scope"] != "experimental-wazuh-shadow" or not meta["supported_groups"]
            or meta["native_contract"] != CONTRACT_VERSION or meta["contract_sha256"] != doc["host"]["contract_sha256"]
            or meta["reference_sha256"] != doc["host"]["reference_sha256"]
            or len(ranges) != len(meta["columns"]) or not all(isfinite(lo) and isfinite(hi) and lo <= hi for lo, hi in ranges)):
        raise ValueError("bundle incompatible with general Native Wazuh route")
    result[NATIVE] = model, meta, entry["sha256"]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    poll = sub.add_parser("poll")
    poll.add_argument("--source", type=Path, required=True)
    poll.add_argument("--work", type=Path, required=True)
    poll.add_argument("--registry", type=Path, required=True)
    poll.add_argument("--partition", required=True)
    poll.add_argument("--candidate", default="context", choices=CANDIDATES)
    poll.add_argument("--limit", type=int, default=128)
    poll.add_argument("--trust-local-artifact", action="store_true")
    poll.add_argument("--quality-bundle", type=Path, help="explicit opt-in TCP Context ablation, leaving the base registry unchanged")
    poll.add_argument("--watch", action="store_true", help="keep polling this read-only alert source")
    poll.add_argument("--idle-seconds", type=float, default=1.0)
    queue = sub.add_parser("queue")
    queue.add_argument("--journal", type=Path, required=True)
    queue.add_argument("--output", type=Path, required=True)
    queue.add_argument("--top", type=int, default=10)
    queue.add_argument("--field", default="hybrid_priority_score")
    queue.add_argument("--include-abstained", action="store_true", default=None,
                       help="also retain unscored rows when reading legacy journals")
    args = parser.parse_args()
    if args.command == "queue":
        write_json(args.output, shadow.queue(args.journal, args.field, args.top, include_abstained=args.include_abstained))
    else:
        from .generalized_shadow import GeneralizedObservation, Registry
        config = read_config(DEFAULT_CONFIG)
        registry = load_registry(args.registry, args.candidate, config["hybrid"], args.trust_local_artifact)
        if args.quality_bundle is not None:
            from .quality_model import load_quality
            if isinstance(registry, Registry) or args.candidate != "context" or NETWORK not in registry:
                parser.error("--quality-bundle requires the TCP Context baseline registry")
            choice = load_quality(args.quality_bundle, hybrid=config["hybrid"], trust=args.trust_local_artifact)
            if choice[1]["reference_sha256"] != registry[NETWORK][1]["reference_sha256"]:
                parser.error("quality bundle reference does not match the baseline registry")
            registry[NETWORK] = choice
        if isinstance(registry, Registry):
            observation = GeneralizedObservation
            binding = registry.binding()
        else:
            observation = ExperimentalObservation
            binding = {"candidate": args.candidate, "registry": {key: values[2] for key, values in registry.items()}}
        if not 0.1 <= args.idle_seconds <= 60:
            parser.error("--idle-seconds must be between 0.1 and 60")
        try:
            while True:
                processor = observation(args.partition, config["hybrid"], registry)
                result = shadow.poll(args.source, args.work, args.partition, None, config, processor=processor,
                                     bundle_fingerprint=binding, limit=args.limit)
                if result["consumed"] or not args.watch:
                    print(json.dumps(result, allow_nan=False), flush=True)
                if not args.watch:
                    break
                if not result["batch_limit_reached"]:
                    sleep(args.idle_seconds)
        except KeyboardInterrupt:
            if not args.watch:
                raise


if __name__ == "__main__":
    main()

"""Checksummed generalized registry and a shared Manager shadow observation."""
from dataclasses import dataclass
import json
from math import isfinite
from time import perf_counter_ns

from .alert_behavior import NETWORK as FROZEN_TCP
from .alert_shadow import ExperimentalObservation, UnifiedRegistry, load_legacy_registry
from .anomaly import prioritize
from .behavior import vector
from .collection import digest
from .domain_forest import load_scorer
from .forest import matrix
from .generalized import CLOCK, CONTRACT, GENERALIZED_CONTRACTS, HOST, NETWORK, SHADOW_SCHEMA, SharedHistory, project_alert


@dataclass(frozen=True)
class Registry:
    frozen_tcp: dict
    selected: dict
    fingerprint: str

    def binding(self):
        return {"registry_sha256": self.fingerprint, "frozen": self.frozen_tcp[FROZEN_TCP][2],
                "selected": {route: item[2] for route, item in self.selected.items()}}


def load_generalized_registry(root, doc, hybrid, trust):
    files = (("feature_contracts.json", "contract_sha256"), ("dataset_manifest.json", "dataset_sha256"),
             ("training_support.json", "support_sha256"))
    for filename, expected in files:
        if digest(root / filename) != doc[expected]:
            raise ValueError(f"generalized registry {filename} checksum mismatch")
    baseline = root / doc["frozen_tcp"]["registry"]
    if digest(baseline) != doc["frozen_tcp"]["sha256"]:
        raise ValueError("frozen Network registry checksum mismatch")
    loaded = load_legacy_registry(baseline.parent, json.loads(baseline.read_text()), "context", hybrid, trust)
    if set(loaded) != {FROZEN_TCP}:
        raise ValueError("generalized registry requires the frozen TCP scorer")
    selected = {}
    for route, name in doc["selected"].items():
        if route not in GENERALIZED_CONTRACTS or name not in GENERALIZED_CONTRACTS[route]:
            raise ValueError("invalid generalized model selection")
        entry = doc["models"][route][name]
        groups = frozenset(entry["shadow_groups"])
        if not groups or not entry["ecdf_admitted"]:
            raise ValueError("generalized model has no admitted shadow group")
        path = root / "models" / route / name
        fingerprint = digest(path / "sha256.json")
        if fingerprint != entry["sha256"]:
            raise ValueError("generalized bundle checksum mismatch")
        model, meta = load_scorer(path, trust=trust)
        ranges = meta.get("reference_ranges", ())
        if (model.route != route or model.candidate != name or meta["hybrid"] != hybrid
                or meta["clock_policy"] != CLOCK or meta["contract"] != CONTRACT
                or meta["observation_semantics"] != "wazuh-alert-only"
                or meta["scope"] != "experimental-wazuh-generalized-shadow"
                or meta["reference_sha256"] != doc["dataset_sha256"]
                or meta["contract_sha256"] != doc["contract_sha256"]
                or not groups <= set(meta["supported_groups"])
                or len(ranges) != len(meta["columns"])
                or not all(isfinite(lo) and isfinite(hi) and lo <= hi for lo, hi in ranges)):
            raise ValueError("generalized bundle incompatible with runtime or registry")
        selected[route] = model, meta, fingerprint, groups
    return Registry(loaded, selected, digest(root / "registry.json"))


def estimate_features(model, meta, values):
    observed = matrix([vector(values, model.route, model.candidate)])
    outside = [name for name, value, (lo, hi) in zip(meta["columns"], observed[0], meta["reference_ranges"])
               if value < lo or value > hi]
    return outside


class GeneralizedObservation(ExperimentalObservation):
    """Observe one Manager stream before choosing a route-specific scorer."""
    schema = SHADOW_SCHEMA

    def __init__(self, partition, hybrid, registry):
        super().__init__(partition, hybrid, UnifiedRegistry(registry.frozen_tcp))
        self.schema = SHADOW_SCHEMA
        self.generalized = registry.selected
        self.shared = SharedHistory()

    def pack(self, observe):
        snapshot = super().pack(observe)
        snapshot["shared_manager_scopes"] = self.pack_scopes(self.shared.scopes)
        snapshot["shared_manager_stats"] = dict(self.shared.stats)
        return snapshot

    def restore(self, snapshot):
        super().restore(snapshot)
        self.restore_scopes(self.shared.scopes, snapshot["shared_manager_scopes"])
        self.shared.stats.clear()
        self.shared.stats.update(snapshot["shared_manager_stats"])

    def observe(self, record):
        projected = project_alert(record)
        values, status = self.shared.features(projected)
        baseline = super().features(record)
        return baseline, projected, values, status

    def score_projected(self, baseline, projected, values, status):
        base_row, base_event, base_values, base_status, base_group = baseline
        row = dict(base_row)
        event = projected.event
        loaded = self.generalized.get(event.route) if event else None
        eligible = bool(loaded and projected.group in loaded[3] and values is not None
                        and (loaded[0].candidate == "context" or status == "warm"))
        if base_event and base_event.route == FROZEN_TCP and not eligible:
            row = super().score_row(row, base_event, base_values, base_status, base_group)
            row["shared_history_status"] = status
            row["routing_provenance"] = "frozen_tcp_baseline"
            return row
        row.update(event_family=projected.family, event_type=projected.group,
                   route=event.route if event else None, shared_history_status=status,
                   feature_clock_epoch_s=event.event_time if event else None, feature_clock_policy=CLOCK if event else None,
                   history_status=status, routing_provenance="generalized_manager_projection")
        if not eligible:
            reason = projected.reason or ("generalized_history_" + status if loaded and values is not None
                                          and projected.group in loaded[3] else
                                          "generalized_group_outside_shadow_support" if loaded else
                                          "generalized_model_unavailable")
            if status == "duplicate":
                row.update(score_status="duplicate", triage_route="deduplicated", reason="same_alert_identity")
            else:
                row.update(score_status="insufficient_evidence" if event else "out_of_scope",
                           triage_route="request_evidence", reason=reason)
            return prioritize(row, None, None, self.config)
        model, meta, fingerprint, _ = loaded
        start = perf_counter_ns()
        row = prioritize(row, (values, status == "warm", None), model, self.config)
        row["out_of_reference_features"] = estimate_features(model, meta, values)
        self.inference_ms.append((perf_counter_ns() - start) / 1e6)
        row["scoring_provenance"] = {"scope": meta["scope"], "bundle_sha256": fingerprint,
                                      "reference_sha256": meta["reference_sha256"], "strategy": meta["strategy"],
                                      "calibration_semantics": meta["calibration_semantics"]}
        return row

    def process(self, record):
        return self.score_projected(*self.observe(record))

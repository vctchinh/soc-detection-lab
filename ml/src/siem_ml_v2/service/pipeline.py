"""Shared causal point scoring for offline and live arrivals."""
from dataclasses import dataclass
from datetime import datetime, timezone

from siem_ml.features import number
from ..behavior.correlate import OnlineCampaignizer
from ..behavior.engine import BehaviorEngine
from ..behavior.features import FEATURE_SETS, flatten, vectorize
from ..behavior.fusion import CriticalLane, noisy_or
from ..behavior.heuristic import behavior_heuristic

LANE = CriticalLane()
FULL_FEATURE_SET = "basic+ext+conf"


def project(vector, feature_set):
    cats, nums = FEATURE_SETS[feature_set]
    return {name: vector[name] for name in cats + nums}


def behavioral_features(alert, engine):
    ent, blocks, flags = engine.process(alert)
    return ent, flatten(ent, blocks), flags


def alert_policy(alert, raw):
    level = number(alert.rule.get("level"), 16)
    if level < 0:
        raise ValueError("invalid Wazuh rule level")
    behavior, reasons, signals = behavior_heuristic(raw)
    return level * 100 / 16, LANE.must_review(level), behavior, reasons, signals


def score_vector(vector, scorer, scale):
    output = scorer(project(vector, scorer.feature_set))
    return output, scale.continuous_score(output)


def timestamp(clock):
    return datetime.fromtimestamp(clock, timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class AlertResult:
    doc_id: str
    index: str
    alert: dict
    incident: dict
    vector: dict
    raw_anomaly: float


class PipelineState:
    def __init__(self, scorer, scale, model_version, *, configuration="D", namespace="local"):
        if configuration not in ("A", "B", "C", "D"):
            raise ValueError("unknown priority configuration")
        self.engine = BehaviorEngine()
        self.campaignizer = OnlineCampaignizer()
        self.incidents = {}
        self.scorer, self.scale = scorer, scale
        self.model_version = model_version
        self.configuration = configuration
        self.namespace = namespace

    def prune(self):
        active = {value for _, value in self.campaignizer.active.items.values()}
        self.incidents = {key: value for key, value in self.incidents.items() if key in active}


def score_one(alert, state):
    """Realtime D/B uses noisy-OR. RRF requires a completed campaign population."""
    ent, raw, flags = behavioral_features(alert, state.engine)
    severity, critical, behavior, reasons, signals = alert_policy(alert, raw)
    vector = vectorize(raw, FULL_FEATURE_SET)
    raw_anomaly, anomaly = score_vector(vector, state.scorer, state.scale)
    priority = point_priority(state.configuration, severity, behavior, anomaly)
    key = state.campaignizer.assign(ent, flags["clock"])
    campaign_id = f"{state.namespace}:{key}"
    clock = timestamp(flags["clock"])
    incident = state.incidents.setdefault(key, dict(
        campaign_id=campaign_id, first_seen=clock, last_seen=clock, members=0, max_priority=0.0,
        max_anomaly=0.0, lane="ranked", top_reasons=[], status="open", n_signals=0, rule_severity=0.0))
    incident["last_seen"] = clock
    incident["members"] += 1
    incident["max_priority"] = max(priority, incident["max_priority"])
    incident["max_anomaly"] = max(anomaly, incident["max_anomaly"])
    incident["n_signals"] = max(signals, incident["n_signals"])
    incident["rule_severity"] = max(severity, incident["rule_severity"])
    if critical:
        incident["lane"] = "critical"
    top = {item["feature"]: item["evidence"] for item in incident["top_reasons"]}
    for name, value in reasons:
        top[name] = max(value, top.get(name, 0))
    incident["top_reasons"] = [dict(feature=name, evidence=value) for name, value in
                               sorted(top.items(), key=lambda x: (-x[1], x[0]))[:3]]

    doc_id = alert.alert_id or alert.dedup_key.hex()
    event_clock = timestamp(alert.available_at)
    document = {
        "alert_id": doc_id, "@timestamp": event_clock, "rule_severity": severity, "anomaly_score": anomaly,
        "behavior_score": behavior, "investigation_priority": priority, "config": state.configuration,
        "campaign_id": campaign_id, "reasons": [dict(feature=name, evidence=value) for name, value in reasons],
        "history_confidence": {"host": raw["host_conf"], "src": raw["src_conf"]},
        "entity_status": {name: raw[f"{name}_status"] for name in ("host", "src", "pair")},
        "late": bool(flags["late"]), "model_version": state.model_version,
        "engine_version": BehaviorEngine.VERSION, "n_signals": signals,
        "lane": "critical" if critical else "ranked",
    }
    return AlertResult(doc_id, "wazuh-ai-alerts-" + event_clock[:10].replace("-", "."),
                       document, incident.copy(), vector, raw_anomaly)


def point_priority(configuration, severity, behavior, anomaly):
    if configuration == "A":
        return severity
    if configuration == "C":
        return anomaly
    return noisy_or(severity, behavior if configuration == "B" else anomaly)

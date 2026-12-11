"""Realtime G documents and state, sharing the frozen offline session scorer."""
from bisect import bisect_left, bisect_right
import json
from math import isfinite
from pathlib import Path

import joblib
import numpy as np

from ..ait_session_dev import POPULATION, PROTOCOL_SHA256, SessionModel, score_sessions
from ..behavior.engine import BehaviorEngine
from ..behavior.session import ActorSessionizer
from ..behavior.session_features import SESSION_FEATURES, session_vector
from ..train import sha256
from .pipeline import AlertResult, PipelineState, alert_policy, behavioral_features, timestamp

DISPLAY_FEATURES = ("s_families", "s_ports", "s_stage_max", "s_burst", "s_max_rank5")
HOST_CAP, RULE_CAP = 32, 16


def priority_key(critical, severity, anomaly):
    """Display key using integer Wazuh levels. Use unrounded anomaly for bucket ties."""
    return int(critical) * 1_000_000 + severity * 1_000 + round(anomaly * 9.99)


def priority_band(critical, severity, anomaly, threshold):
    if critical:
        return "critical"
    if severity >= 10:
        return "high"
    return "elevated" if anomaly >= threshold else "normal"


def load_session_pipeline(selection_path, namespace, feature_reference=None):
    path = Path(selection_path)
    selection_digest = sha256(path)
    if selection_digest != path.with_name("selection.sha256").read_text().strip():
        raise ValueError("session selection SHA-256 mismatch")
    choice = json.loads(path.read_text(encoding="utf-8"))
    if choice["protocol_sha256"] != PROTOCOL_SHA256 or choice["selected"] != "G":
        raise ValueError("expected frozen ait-dev-006 selection G")
    paths = {name: path.parent / "models/session" / f"{name}.joblib" for name in ("model", "scale")}
    digests = {name: sha256(asset) for name, asset in paths.items()}
    if digests != choice["assets"]:
        raise ValueError("session model or scale SHA-256 mismatch")
    bundle = joblib.load(paths["model"])
    scale = joblib.load(paths["scale"])
    if (bundle["features"] != SESSION_FEATURES or bundle["engine"] != BehaviorEngine.VERSION
            or bundle["scale"] != scale or scale.split != "validation"
            or scale.smoke_only or scale.population != POPULATION):
        raise ValueError("invalid session model metadata")
    reference = {}
    if feature_reference:
        artifact = Path(feature_reference["path"])
        if sha256(artifact) != feature_reference["sha256"]:
            raise ValueError("feature percentile reference SHA-256 mismatch")
        data = json.loads(artifact.read_text(encoding="utf-8"))
        if (data["model_sha256"] != digests["model"] or data["scale_sha256"] != digests["scale"]
                or data["population"] != POPULATION or set(data["features"]) != set(SESSION_FEATURES)):
            raise ValueError("feature percentile reference provenance mismatch")
        reference = {name: tuple(sorted(values)) for name, values in data["features"].items()}
        if (len({len(values) for values in reference.values()}) != 1
                or any(not values or not all(isfinite(value) for value in values) for values in reference.values())):
            raise ValueError("invalid feature percentile reference")
    return SessionPipeline(SessionModel(bundle["forest"]), scale, digests["model"], namespace, reference)


class SessionPipeline(PipelineState):
    def __init__(self, model, scale, version, namespace, feature_reference=None):
        super().__init__(model, scale, version, namespace=namespace)
        self.configuration = "G"
        self.sessions = ActorSessionizer()
        self.feature_reference = feature_reference or {}
        self.elevated_threshold = float(np.quantile([scale.continuous_score(v) for v in scale.ordered], .99))

    def reasons(self, vector):
        result = []
        for name, values in self.feature_reference.items():
            value = vector[name]
            percentile = 100 * (bisect_left(values, value) + bisect_right(values, value)) / (2 * len(values))
            result.append(dict(feature=name, percentile=percentile, value=value))
        return sorted(result, key=lambda row: (-row["percentile"], row["feature"]))[:3]

    def score_many(self, alerts):
        items = []
        for alert in alerts:
            ent, raw, flags = behavioral_features(alert, self.engine)
            severity, critical, _, _, _ = alert_policy(alert, raw)
            clock = flags["clock"]
            state = self.sessions.update(alert, ent, raw, now=clock, severity=severity)
            vector = session_vector(state, clock) if state is not None else None
            campaign = self.campaignizer.assign(ent, clock)
            items.append((alert, ent, flags, int(severity * 16 / 100), critical, vector, campaign))
        scores = score_sessions(self.scorer, self.scale, [item[5] for item in items])
        for item, (raw_score, anomaly) in zip(items, scores):
            yield self.document(*item, raw_score, anomaly)

    def document(self, alert, ent, flags, severity, critical, vector, campaign, raw_score, anomaly):
        campaign_id = f"{self.namespace}:{campaign:020d}"
        clock = timestamp(flags["clock"])
        incident = self.incidents.setdefault(campaign, dict(
            campaign_id=campaign_id, first_seen=clock, last_seen=clock, members=0,
            severity_max=0, session_anomaly_max=0.0, lane="ranked", src=alert.src,
            hosts=[], families=[], rule_ids=[], model_version=self.model_version,
            protocol_sha256=PROTOCOL_SHA256, configuration="G"))
        incident["last_seen"] = clock
        incident["members"] += 1
        incident["severity_max"] = max(severity, incident["severity_max"])
        incident["session_anomaly_max"] = max(anomaly, incident["session_anomaly_max"])
        if critical:
            incident["lane"] = "critical"
        for name, value, cap in (("hosts", ent.host, HOST_CAP), ("families", ent.family, HOST_CAP),
                                 ("rule_ids", alert.rule.get("id"), RULE_CAP)):
            values = incident[name]
            if value is not None and len(values) < cap and str(value) not in values:
                incident[name] = [*values, str(value)]
        in_lane = incident["lane"] == "critical"
        level, score = incident["severity_max"], incident["session_anomaly_max"]
        incident["ai"] = dict(priority_key=priority_key(in_lane, level, score),
                              priority_band=priority_band(in_lane, level, score, self.elevated_threshold))
        doc_id = alert.alert_id or alert.dedup_key.hex()
        event = timestamp(alert.available_at)
        filled = vector if vector is not None else session_vector(None, flags["clock"])
        doc = {"alert_id": doc_id, "@timestamp": event, "campaign_id": campaign_id, "severity": severity,
               "session_anomaly": anomaly, "late": bool(flags["late"]), "configuration": "G",
               "model_version": self.model_version, "protocol_sha256": PROTOCOL_SHA256,
               "engine_version": BehaviorEngine.VERSION,
               "ai": {"priority_band": priority_band(critical, severity, anomaly, self.elevated_threshold),
                      "session_features": {name: filled[name] for name in DISPLAY_FEATURES},
                      "reasons": self.reasons(vector) if vector is not None else [],
                      "reasons_available": bool(self.feature_reference) and vector is not None}}
        return AlertResult(doc_id, "wazuh-ai-alerts-" + event[:10].replace("-", "."),
                           doc, incident.copy(), filled, raw_score)

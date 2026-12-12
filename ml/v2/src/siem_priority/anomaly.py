"""Shared preprocessing, causal observation and priority contract for SSH IF."""
from collections import OrderedDict
from hashlib import blake2b
from math import isfinite, log1p

from siem_ml.alerts import object_or_empty, timestamp, unwrap

from .features import History, context, entity
from .ssh import adapt_ssh

SCHEMA = "ssh-if-features-1"
OUTPUT = "ssh-if-shadow-1"
METHODS = ("password", "publickey", "keyboard", "other")
BASE = ("failure", "invalid_account", "ipv6_peer", "has_peer_port", "has_process") + tuple(
    "method_" + name for name in METHODS
)
HISTORY = tuple(
    f"{name}_{sec}s" for sec in (60, 300) for name in
    ("prior_events", "prior_failures", "prior_successes", "event_diversity", "failure_ratio", "prior_same_process")
) + ("has_prior", "previous_gap_s")
COLUMNS = {"context": BASE, "context_history": BASE + HISTORY}
HISTORY_LIMITS = {"max_keys": 64, "max_events": 256}
RECENT_LIMIT = 8192


def digest_key(value):
    return blake2b(repr(value).encode(), digest_size=16).hexdigest()


def vector(features, candidate):
    row = [float(features[name]) for name in COLUMNS[candidate]]
    if not all(isfinite(x) and x >= 0 for x in row):
        raise ValueError("invalid numeric feature")
    # Fixed numeric transform. This adds no trainable state or test-derived statistics.
    return [log1p(x) if name.startswith("prior_") or name == "previous_gap_s" else x
            for name, x in zip(COLUMNS[candidate], row)]


def numeric_features(alert, values):
    event = alert.event
    base = context(alert)
    method = event.method
    method = "keyboard" if method and method.startswith("keyboard-interactive") else method
    if method not in METHODS:
        method = "other"
    body = event.message.body if event.message else ""
    result = {
        "failure": int(base["auth_outcome"] == "failure"),
        "invalid_account": int(" for invalid user " in body or " for illegal user " in body),
        "ipv6_peer": int(bool(event.peer and ":" in event.peer)),
        "has_peer_port": int(event.peer_port is not None),
        "has_process": base["has_process"],
    }
    result.update({f"method_{name}": int(name == method) for name in METHODS})
    result.update({name: values[name] for name in HISTORY if not name.startswith("failure_ratio")})
    for sec in (60, 300):
        failures = values[f"prior_failures_{sec}s"]
        outcomes = failures + values[f"prior_successes_{sec}s"]
        result[f"failure_ratio_{sec}s"] = failures / outcomes if outcomes else 0.0
    return result


class Observation:
    """Common train/replay path. Dedup runs before any state update."""
    def __init__(self, partition, coverage_start=None):
        self.partition = partition
        self.coverage_start = coverage_start
        self.history = History(**HISTORY_LIMITS)
        self.recent = OrderedDict()
        self.representations = OrderedDict()
        self.sequence = 0

    @staticmethod
    def _remember(cache, key, value):
        cache[key] = value
        cache.move_to_end(key)
        if len(cache) > RECENT_LIMIT:
            cache.popitem(last=False)

    def _duplicate(self, identity, source_key, channel):
        if identity in self.recent:
            return True
        self._remember(self.recent, identity, None)
        if not source_key or channel not in ("journald", "/var/log/auth.log", "/var/log/secure"):
            return False
        channels = self.representations.get(source_key, {})
        previous = max(channels.values(), default=0)
        count = channels.get(channel, 0) + 1
        self._remember(self.representations, source_key, channels | {channel: count})
        return count <= previous

    def accept(self, record, ingest_time=None):
        self.sequence += 1
        row = {
            "schema": OUTPUT, "partition": self.partition, "arrival_seq": self.sequence,
            "alert_ref": None, "event_type": None, "security_context": "UNKNOWN",
            "ai_priority": None, "score": None, "raw_anomaly_score": None, "normalized_anomaly_score": None,
            "wazuh_level": None, "hybrid_priority_score": None, "severity_score": None,
            "priority_source": None, "model_version": None, "evidence": {}, "clock_origin": None,
            "availability_epoch_s": None, "calibration_status": "unavailable",
            "score_status": "unsupported", "triage_route": "request_evidence", "reason": None,
        }
        try:
            payload = unwrap(record)
            rule = object_or_empty(payload.get("rule"))
            level = rule.get("level")
            row["wazuh_level"] = level if type(level) is int and 0 <= level <= 16 else None
            row["alert_ref"] = payload.get("id") if isinstance(payload.get("id"), str) else None
            row["correlation_signal"] = {"100111": 2, "100110": 1}.get(str(rule.get("id")), 0)
            alert = adapt_ssh(record, partition=self.partition, ordinal=self.sequence, available_at=ingest_time)
        except ValueError as exc:
            reason = str(exc)
            row["reason"] = reason
            if reason == "out_of_scope" or reason.startswith("unsupported_"):
                row.update(score_status="out_of_scope", triage_route="out_of_scope")
            return row, None, None, None

        event = alert.event
        msg = event.message
        identity = digest_key(alert.dedup_key)
        source_key = None
        if msg and msg.clock and msg.host:
            source_clock = timestamp(msg.clock)
            source_clock = source_clock if source_clock is not None else (msg.clock, int(alert.manager_time // 86400))
            source_key = digest_key((alert.observer, source_clock, msg.host.casefold(), msg.program, msg.pid, msg.body))
        row.update(event_type=event.event_type, clock_origin=alert.clock_origin,
                   availability_epoch_s=alert.available_at)
        if self._duplicate(identity, source_key, payload.get("location")):
            row.update(score_status="duplicate", triage_route="deduplicated", reason="same_alert_or_source_representation")
            return row, None, identity, source_key

        if self.coverage_start is None:
            self.coverage_start = alert.available_at
        capacity_before = (self.history.stats["key_evicted"], self.history.stats["event_cap_hit"])
        values = self.history.observe(alert, include_session=True)
        row["evidence"] = {"auth_outcome": event.outcome, "entity_scope": entity(alert)[1],
                           "auth_method": event.method,
                           **{name: values[name] for name in HISTORY if name in values}}
        capacity_after = (self.history.stats["key_evicted"], self.history.stats["event_cap_hit"])
        if capacity_after != capacity_before:
            self.coverage_start = alert.available_at
        elif values["late"]:
            self.coverage_start = self.history.watermark
        eligible = event.outcome in {"success", "failure"} and entity(alert)[1] == "peer_account"
        if not eligible:
            row.update(score_status="insufficient_evidence", reason="missing_explicit_outcome_or_entity")
            return row, None, identity, source_key
        if values["late"] or alert.available_at < self.coverage_start:
            row.update(score_status="insufficient_evidence", reason="late_or_before_coverage")
            return row, None, identity, source_key

        warm = alert.available_at - self.coverage_start >= 300
        row["evidence"]["history_warm"] = warm
        row["evidence"]["has_session_process"] = event.process_id is not None
        return row, (numeric_features(alert, values), warm, digest_key(entity(alert))), identity, source_key


def severity(level, config):
    return None if level is None else level / config["max_wazuh_level"]


def prioritize(row, sample, scorer, config):
    sev = severity(row["wazuh_level"], config)
    row["severity_score"] = sev
    if sample is None:
        return row
    features, warm, _ = sample
    if scorer is None:
        row.update(score_status="model_unavailable", reason="no_verified_pilot")
        return row
    if scorer.candidate == "context_history" and not warm:
        row.update(score_status="insufficient_evidence", reason="history_warming_or_truncated")
        return row
    raw, normalized = scorer.score(features)
    row.update(raw_anomaly_score=raw, normalized_anomaly_score=normalized, score=normalized,
               priority_source="isolation_forest", calibration_status="reference_percentile",
               model_version=scorer.version, score_status="scored", triage_route="shadow_ranked",
               reason="scored_against_reference")
    if sev is not None:
        row["hybrid_priority_score"] = 100 * (config["anomaly_weight"] * normalized + config["severity_weight"] * sev)
        row["priority_source"] = "hybrid"
    return row


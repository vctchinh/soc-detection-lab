"""Offline replay and an injectable interface for a future approved scorer."""
from collections import Counter, OrderedDict
from dataclasses import dataclass
import json
from math import isfinite
from typing import Protocol

from .features import History, context
from .ssh import adapt_ssh

OUTPUT_VERSION = "ssh-alert-priority-v2-draft-1"
LABELS = ("ROUTINE", "NEEDS_REVIEW")


@dataclass(frozen=True)
class ModelDecision:
    priority: str | None
    score: float | None
    reason: str


class Scorer(Protocol):
    version: str

    def __call__(self, features: dict) -> ModelDecision: ...


class Replay:
    def __init__(self, partition, *, scorer=None, max_recent=32768, history=None):
        if max_recent < 1:
            raise ValueError("invalid dedup limit")
        self.partition = partition
        self.scorer = scorer
        self.max_recent = max_recent
        self.history = History() if history is None else history
        self.recent = OrderedDict()
        self.sequence = 0
        self.stats = Counter()

    def accept(self, record, ingest_time=None):
        self.sequence += 1
        result = {
            "schema": OUTPUT_VERSION, "partition": self.partition, "arrival_seq": self.sequence,
            "alert_ref": None, "event_type": None, "security_context": "UNKNOWN",
            "ai_priority": None, "score": None, "score_status": "unsupported",
            "priority_source": None, "triage_route": "request_evidence", "reason": None,
            "clock_origin": None, "availability_epoch_s": None, "model_version": None,
        }
        try:
            alert = adapt_ssh(record, partition=self.partition, ordinal=self.sequence, available_at=ingest_time)
        except ValueError as exc:
            result["reason"] = str(exc)
            if str(exc) == "out_of_scope" or str(exc).startswith("unsupported_"):
                result.update(triage_route="out_of_scope", score_status="out_of_scope")
            return result
        result.update(alert_ref=alert.alert_id or None, event_type=alert.event.event_type,
                      clock_origin=alert.clock_origin, availability_epoch_s=alert.available_at)
        if alert.dedup_key in self.recent:
            result.update(score_status="duplicate", reason="recent_canonical_duplicate", triage_route="deduplicated")
            return result
        self.recent[alert.dedup_key] = None
        if len(self.recent) > self.max_recent:
            self.recent.popitem(last=False)
        features = context(alert) | self.history.observe(alert)
        if alert.event.outcome not in {"success", "failure"} or features["entity_scope"] != "peer_account":
            result.update(score_status="insufficient_evidence", reason="missing_explicit_outcome_or_entity")
        elif features["late"]:
            result.update(score_status="insufficient_evidence", reason="late_arrival")
        elif self.scorer is None:
            result.update(score_status="model_unavailable", reason="no_approved_model")
        else:
            decision = self.scorer(features)
            if decision.priority is None and decision.score is None:
                result.update(score_status="abstained", reason=decision.reason, model_version=self.scorer.version)
            else:
                if (decision.priority not in LABELS or type(decision.score) not in {float, int}
                        or not isfinite(decision.score) or not 0 <= decision.score <= 1):
                    raise ValueError("invalid model decision")
                result.update(ai_priority=decision.priority, score=decision.score, score_status="scored",
                              priority_source="ml", reason=decision.reason, model_version=self.scorer.version,
                              triage_route="analyst_review" if decision.priority == "NEEDS_REVIEW" else "routine_queue")
        return result


def replay_file(source, destination, partition):
    engine = Replay(partition)
    with source.open(encoding="utf-8") as reader, destination.open("x", encoding="utf-8") as writer:
        for line in reader:
            try:
                record = json.loads(line)
            except ValueError:
                record = None
            result = engine.accept(record)
            writer.write(json.dumps(result, allow_nan=False) + "\n")
            engine.stats[result["score_status"]] += 1
    return {"statuses": dict(engine.stats), "history": dict(engine.history.stats)}

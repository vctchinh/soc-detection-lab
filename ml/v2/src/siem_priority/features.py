"""Causal features. Entity identifiers are state keys only."""
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field

MISSING = "<missing>"


def entity(alert):
    event = alert.event
    if event.peer and event.account:
        return (alert.observer, "peer_account", event.peer, event.account)
    if event.peer:
        return (alert.observer, "peer", event.peer)
    if event.account:
        return (alert.observer, "account", event.account)
    return (alert.observer, "observer")


@dataclass
class Window:
    events: deque = field(default_factory=deque)
    kinds: Counter = field(default_factory=Counter)
    outcomes: Counter = field(default_factory=Counter)
    processes: Counter = field(default_factory=Counter)

    def trim(self, cutoff, capacity):
        while self.events and (self.events[0][0] <= cutoff or len(self.events) > capacity):
            _, kind, outcome, process = self.events.popleft()
            for counts, value in ((self.kinds, kind), (self.outcomes, outcome), (self.processes, process)):
                counts[value] -= 1
                if not counts[value]:
                    del counts[value]

    def insert(self, now, event, capacity):
        self.events.append((now, event.event_type, event.outcome, event.process_id))
        self.kinds[event.event_type] += 1
        self.outcomes[event.outcome] += 1
        self.processes[event.process_id] += 1
        self.trim(float("-inf"), capacity)


class History:
    def __init__(self, *, max_keys=256, max_events=512):
        if min(max_keys, max_events) < 1:
            raise ValueError("invalid history limits")
        self.max_keys = max_keys
        self.max_events = max_events
        self.buckets = OrderedDict()
        self.watermark = float("-inf")
        self.stats = Counter()

    def observe(self, alert, *, include_session=False):
        now = alert.available_at
        short, long = Window(), Window()
        late = now < self.watermark
        if late:
            self.stats["late"] += 1
            values = self._features(now, short, long, late)
            if include_session:
                values.update(prior_same_process_60s=0, prior_same_process_300s=0)
            return values
        self.watermark = now
        while self.buckets and next(iter(self.buckets.values()))[0] <= now - 300:
            self.buckets.popitem(last=False)
            self.stats["ttl_evicted"] += 1
        key = entity(alert)
        existing = self.buckets.pop(key, None)
        if existing:
            _, short, long = existing
        elif len(self.buckets) == self.max_keys:
            self.buckets.popitem(last=False)
            self.stats["key_evicted"] += 1
        short.trim(now - 60, self.max_events)
        long.trim(now - 300, self.max_events)
        values = self._features(now, short, long, late)
        process = alert.event.process_id
        if include_session:
            values["prior_same_process_60s"] = short.processes[process] if process is not None else 0
            values["prior_same_process_300s"] = long.processes[process] if process is not None else 0
        if len(long.events) == self.max_events:
            self.stats["event_cap_hit"] += 1
        short.insert(now, alert.event, self.max_events)
        long.insert(now, alert.event, self.max_events)
        self.buckets[key] = (now, short, long)
        return values

    @staticmethod
    def _features(now, short, long, late):
        values = {}
        for sec, window in ((60, short), (300, long)):
            values.update({
                f"prior_events_{sec}s": len(window.events),
                f"prior_failures_{sec}s": window.outcomes["failure"],
                f"prior_successes_{sec}s": window.outcomes["success"],
                f"event_diversity_{sec}s": len(window.kinds),
            })
        values["has_prior"] = int(bool(long.events))
        values["previous_gap_s"] = now - long.events[-1][0] if long.events else 0.0
        values["late"] = int(late)
        return values


def context(alert):
    event = alert.event
    return {
        "event_type": event.event_type,
        "auth_outcome": event.outcome or MISSING,
        "auth_method": event.method or MISSING,
        "session_action": event.session_action or MISSING,
        "entity_scope": entity(alert)[1],
        "has_peer": int(event.peer is not None),
        "has_account": int(event.account is not None),
        "has_process": int(event.process_id is not None),
    }


CONTEXT_CATEGORIES = ("event_type", "auth_outcome", "auth_method", "session_action", "entity_scope")
CONTEXT_NUMERIC = ("has_peer", "has_account", "has_process")
HISTORY_NUMERIC = (
    "prior_events_60s", "prior_failures_60s", "prior_successes_60s", "event_diversity_60s",
    "prior_events_300s", "prior_failures_300s", "prior_successes_300s", "event_diversity_300s",
    "has_prior", "previous_gap_s", "late",
)


@dataclass(frozen=True)
class FeatureContract:
    version: str
    columns: tuple[str, ...]

    @property
    def fields(self):
        return {name: {"dtype": "category" if name in CONTEXT_CATEGORIES else
                       "float" if name == "previous_gap_s" else "integer"} for name in self.columns}


SCHEMAS = {
    "context": FeatureContract("ssh-priority-context-draft-1", CONTEXT_CATEGORIES + CONTEXT_NUMERIC),
    "context_history": FeatureContract("ssh-priority-history-draft-1", CONTEXT_CATEGORIES + CONTEXT_NUMERIC + HISTORY_NUMERIC),
}

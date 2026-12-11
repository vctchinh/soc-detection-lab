"""Causal actor sessions. Event identifiers remain bounded state keys."""
from collections import Counter, deque
from dataclasses import dataclass, field
from math import isfinite, log2
import pickle

from .entities import DEFAULT_INTERNAL_NETWORKS, is_internal
from .state import TTLMap

GAP_S = 1800
TTL_S = 3600
MAX_KEYS = 65536
SET_CAP = 256

# Coarse domain ordering for Wazuh families, fixed independently of AIT labels.
STAGE_MAP = dict.fromkeys(("tcp", "udp", "icmp", "ipv6-icmp", "network_scan", "network_scans"), 0)
STAGE_MAP.update(dict.fromkeys(("http", "web"), 1))
STAGE_MAP.update(dict.fromkeys(("auth", "ssh", "pam"), 2))
STAGE_MAP["sudo"] = 4
EXECUTION_FAMILIES = {"audit", "system", "other"}
EXECUTION_GROUPS = {"execution", "process_creation", "process_started", "command_execution", "execve"}


def stage_for(family, groups):
    """Map known families, with explicit execution evidence for generic families."""
    if family in EXECUTION_FAMILIES and any(isinstance(g, str) and g in EXECUTION_GROUPS for g in groups):
        return 3
    return STAGE_MAP.get(family)


def _add(values, key):
    if key is not None and len(values) < SET_CAP:
        values.add(key)


@dataclass(slots=True)
class SessionState:
    session_id: int
    first: float
    last: float
    alerts: int = 0
    families: set = field(default_factory=set)
    rules: set = field(default_factory=set)
    hosts: set = field(default_factory=set)
    ports: set = field(default_factory=set)
    internal_targets: set = field(default_factory=set)
    family_counts: Counter = field(default_factory=Counter)
    family_log_sum: float = 0.0
    previous_family: str | None = None
    family_switches: int = 0
    stages: deque = field(default_factory=lambda: deque(maxlen=SET_CAP))
    stage_min: int | None = None
    stage_max: int | None = None
    stage_ups: int = 0
    severity_max: float = 0.0
    severity_mean: float = 0.0
    auth_failures: int = 0
    novel: int = 0
    max_rank5: float = 0.0
    max_count_60s: int = 0

    def add(self, ent, raw, *, now, severity, stage, target):
        self.alerts += 1
        self.last = now
        for values, key in ((self.families, ent.family), (self.rules, ent.rule_key), (self.hosts, ent.host),
                            (self.ports, ent.dst_port), (self.internal_targets, target)):
            _add(values, key)
        # None is one overflow category once the distinct-family limit is reached.
        family = ent.family if ent.family in self.families else None
        past = self.family_counts[family]
        count = past + 1
        self.family_counts[family] = count
        self.family_log_sum += count * log2(count) - (past * log2(past) if past else 0)
        self.family_switches += self.previous_family is not None and self.previous_family != ent.family
        self.previous_family = ent.family
        if stage is not None:
            self.stage_ups += bool(self.stages and stage > self.stages[-1])
            self.stages.append(stage)
            self.stage_min = stage if self.stage_min is None else min(self.stage_min, stage)
            self.stage_max = stage if self.stage_max is None else max(self.stage_max, stage)
        self.severity_max = max(self.severity_max, severity)
        self.severity_mean += (severity - self.severity_mean) / self.alerts
        self.auth_failures += ent.auth == "failure"
        self.novel += raw["host_rule_novel"] == 1
        self.max_rank5 = max(self.max_rank5, raw["host_rank5"] or 0)
        self.max_count_60s = max(self.max_count_60s, raw["host_count_60s"] or 0)


class ActorSessionizer:
    def __init__(self, gap_s=GAP_S, ttl=TTL_S, max_keys=MAX_KEYS, *, on_close=None):
        if not 0 < gap_s <= ttl:
            raise ValueError("session TTL must cover its gap")
        self.gap_s = gap_s
        self.active = TTLMap(ttl, max_keys, on_evict=self._evicted)
        self.on_close = on_close
        self.watermark = float("-inf")
        self.next_id = 1

    def _evicted(self, _key, state, _now, _reason):
        self._close(state)

    def _close(self, state):
        if self.on_close is not None:
            self.on_close(state)

    def update(self, alert, ent, raw, *, now, severity):
        if not isfinite(now) or now < self.watermark:
            raise ValueError("sessions require a monotone finite clock")
        self.watermark = now
        self.active.expire(now)
        # Resolved src can be the remote peer for outbound traffic. The actor is the original source.
        key = alert.src or ent.host
        if key is None:
            return None
        state = self.active.get(key)
        if state is None or now - state.last >= self.gap_s:
            if state is not None:
                self._close(state)
            state = self.active.put(key, SessionState(self.next_id, now, now), now)
            self.next_id += 1
        else:
            self.active.touch(key, now)
        groups = alert.rule.get("groups")
        stage = stage_for(ent.family, groups if isinstance(groups, list) else ())
        target = alert.dst if ent.source_kind == "suricata_eve" else ent.host
        state.add(ent, raw, now=now, severity=severity, stage=stage,
                  target=target if is_internal(target, DEFAULT_INTERNAL_NETWORKS) else None)
        return state

    def finish(self):
        for _, state in self.active.items.values():
            self._close(state)
        self.active.items.clear()

    def snapshot(self):
        return pickle.dumps(self, protocol=pickle.HIGHEST_PROTOCOL)

    @staticmethod
    def restore(blob):
        value = pickle.loads(blob)
        if not isinstance(value, ActorSessionizer):
            raise TypeError("not an ActorSessionizer snapshot")
        return value

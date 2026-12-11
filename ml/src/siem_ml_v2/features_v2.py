"""Causal bounded state. Identifiers remain keys, never model columns.

Long history is a trailing 24h, capped sample of prior arrivals. Deviation compares
the previous COMPLETED 300s bin to earlier completed bins (including zero bins),
not an expanding mean including the current event. Caps/eviction lower maturity.
UTC hour is explicit; local business timezone parity is not yet verified.
"""
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
import math

from siem_ml.alerts import History
from siem_ml.features import FIELDS, HISTORY_FIELDS, extract, group, number

BASE = tuple(k for k in FIELDS if k not in {"rule_id", "signature_id"})
CAT = tuple(k for k in BASE if FIELDS[k][1]["dtype"] == "category") + (
    "hour_of_day", "auth_outcome", "icmp_type_code", "native_event_family")
NUM = tuple(k for k in BASE if FIELDS[k][1]["dtype"] != "category") + (
    "historical_frequency", "behavior_deviation", "first_seen", "failed_login_count",
    "privileged_exec_flag", "baseline_mature")
COLUMNS = CAT + NUM
MISSING = "<missing>"
NA = "<not_applicable>"


def auth_outcome(alert):
    """Conservative exact group mapping; contradictory groups remain invalid.

    Rule 5402 is a documented sudo operation, not proof of login success.
    Parser/ruleset parity still requires a real-data audit.
    """
    if alert.source != "native":
        return NA
    groups = alert.rule.get("groups", [])
    groups = set(g for g in groups if isinstance(g, str)) if isinstance(groups, list) else set()
    failed = bool(groups & {"authentication_failed", "authentication_failures"})
    success = "authentication_success" in groups
    return "invalid" if failed and success else "failure" if failed else "success" if success else MISSING


def family(alert):
    if alert.source == "native":
        if str(alert.rule.get("id")) == "5402":
            return "sudo"
        if auth_outcome(alert) in {"success", "failure"}:
            return "auth"
        return {"pam": "pam", "sshd": "ssh", "auditd": "audit"}.get(alert.decoder, group(alert.rule))
    if isinstance(alert.data.get("http"), dict):
        return "http"
    if isinstance(alert.data.get("dns"), dict):
        return "dns"
    proto = str(alert.data.get("proto", "")).lower()
    return proto if proto in {"tcp", "udp", "icmp", "ipv6-icmp", "sctp"} else "other"


class Extractor:
    def __init__(self, *, keys=128, per_key=2048, min_windows=12):
        if keys < 1 or per_key < 1 or min_windows < 2:
            raise ValueError("invalid state bounds")
        self.keys, self.per_key, self.min_windows = keys, per_key, min_windows
        self.states = OrderedDict()
        self.history = History(keys=keys, per_key=per_key)
        self.stats = Counter()
        self.watermark = float("-inf")
        self.run_id = None

    def extract(self, alert, run_id):
        """Use one Extractor per independent run/split; output keys and X separately."""
        if self.run_id is not None and run_id != self.run_id:
            raise ValueError("reset extractor between independent runs")
        self.run_id = run_id
        now = alert.available_at
        late = now < self.watermark
        self.watermark = max(now, self.watermark)
        values = dict(zip(BASE, extract(alert, self.history, BASE)))
        event_family, outcome = family(alert), auth_outcome(alert)
        entity = (alert.observer, alert.source)
        state = self.states.get(entity) if late else self.states.pop(entity, None)
        if state is not None and state["last"] <= now - 86400:
            state = None
            self.stats["ttl_evicted"] += 1
        if state is None:
            state = {"events": deque(), "start": now, "last": now, "capped": False}
        events = state["events"]
        while not late and events and events[0][0] <= now - 86400:
            events.popleft()
        # Late records neither read future state nor mutate extended history.
        prior = [] if late else events
        freq = sum(e[1] == event_family for e in prior)
        current_bin = math.floor(now / 300)
        first_bin = max(math.floor(state["start"] / 300) + 1, current_bin - 288)
        bins = Counter(math.floor(e[0] / 300) for e in prior)
        # Exclude partial first bin and current bin; reserve last bin as observation.
        reference = [bins[b] for b in range(first_bin, current_bin - 1)] if not late else []
        mature = (not late and not state["capped"] and len(reference) >= self.min_windows
                  and alert.observer != "<observer_missing>")
        deviation = -1.0
        if mature:
            mean = sum(reference) / len(reference)
            std = math.sqrt(sum((v - mean)**2 for v in reference) / len(reference))
            deviation = abs(bins[current_bin - 1] - mean) / (std + 1.0)
        user = alert.data.get("srcuser") or alert.data.get("dstuser")
        user = user if isinstance(user, str) else None
        related = (alert.src, user)
        failed = sum(e[2] == "failure" and e[3] == related and e[0] > now - 300 for e in prior)
        icmp = NA
        if alert.source == "suricata_eve" and str(alert.data.get("proto", "")).lower() in {"icmp", "ipv6-icmp"}:
            raw = (alert.data.get("icmp_type"), alert.data.get("icmp_code"))
            parsed = tuple(number(v, 255) for v in raw)
            icmp = MISSING if any(v is None for v in raw) else "invalid" if -1 in parsed else f"{parsed[0]}:{parsed[1]}"
        values.update(historical_frequency=freq, behavior_deviation=deviation,
                      first_seen=int(freq == 0), hour_of_day=str(datetime.fromtimestamp(now, timezone.utc).hour),
                      auth_outcome=outcome, failed_login_count=failed if outcome in {"success", "failure"} and any(related) else -1,
                      icmp_type_code=icmp, native_event_family=event_family if alert.source == "native" else NA,
                      privileged_exec_flag=int(str(alert.rule.get("id")) == "5402") if alert.source == "native" else -1,
                      baseline_mature=int(mature))
        if late:
            self.stats["late"] += 1
        else:
            events.append((now, event_family, outcome, related))
            if len(events) > self.per_key:
                events.popleft()
                state["capped"] = True
                self.stats["history_capped"] += 1
            state["last"] = now
            self.states[entity] = state
            if len(self.states) > self.keys:
                self.states.popitem(last=False)
                self.stats["key_evicted"] += 1
        keys = dict(observer=alert.observer, source=alert.source, src=alert.src,
                    run_id=run_id, family=event_family, available_at=now,
                    event_time=alert.event_time, dedup_key=alert.dedup_key.hex(),
                    arrival_seq=alert.arrival_seq)
        return {"keys": keys, "features": {k: values[k] for k in COLUMNS}}


def replay(rows):
    """Reset state per contiguous run, rejecting interleaved run replay."""
    seen, current, extractor = set(), None, None
    for run_id, alert in rows:
        if run_id != current:
            if run_id in seen:
                raise ValueError("interleaved run")
            seen.add(run_id)
            current, extractor = run_id, Extractor()
        yield extractor.extract(alert, run_id)

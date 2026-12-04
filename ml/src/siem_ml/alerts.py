"""Versioned Wazuh alert adapter and causal per-partition history."""
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import json
import re

SCHEMA = "canonical-wazuh-alert-v1"
CLOCK_POLICY = "ait-original-file-order-local-manager-time-v1"
SOURCES = {"native", "suricata_eve"}
UTC = timezone.utc
SYSLOG = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d")
AUDIT = re.compile(r"\baudit\((\d+)(?:\.\d+)?:")
ACCESS = re.compile(r"\[(\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")
FAST = re.compile(r"^\d\d/\d\d/\d{4}-\d\d:\d\d:\d\d\.\d+")
EXIM = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d")


def object_or_empty(value):
    return value if isinstance(value, dict) else {}


def unwrap(record):
    if not isinstance(record, dict):
        raise ValueError("expected_json_object")
    if "_source" in record:
        if not {"_index", "_id"} <= record.keys() or not isinstance(record["_source"], dict):
            raise ValueError("invalid_search_hit")
        return record["_source"]
    return record


def classify(alert, data):
    location = alert.get("location")
    if isinstance(location, str) and location.endswith("/suricata/fast.log"):
        return "suricata_fast"
    if data.get("event_type") == "alert" and isinstance(data.get("alert"), dict):
        return "suricata_eve"
    if isinstance(location, str) and location.endswith("/suricata/eve.json"):
        return "suricata_other"
    if "AMiner" in alert and "LogData" in alert:
        return "aminer"
    return "native"


@lru_cache(maxsize=8192)
def parse_time(value, dialect="iso"):
    if not isinstance(value, str):
        return None
    try:
        if dialect == "iso":
            dt = datetime.fromisoformat(value)
            return dt.timestamp() if dt.tzinfo else None
        pattern = {"syslog": "%Y %b %d %H:%M:%S", "fast": "%m/%d/%Y-%H:%M:%S.%f",
                   "http": "%d/%b/%Y:%H:%M:%S %z", "exim": "%Y-%m-%d %H:%M:%S",
                   "error": "%b %d %H:%M:%S.%f %Y"}[dialect]
        dt = datetime.strptime("2022 " + value if dialect == "syslog" else value, pattern)
        return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()
    except (ValueError, OverflowError):
        return None


def timestamp(value, dialect="iso"):
    return parse_time(value, dialect) if isinstance(value, str) else None


def original_clock(alert, data):
    if data.get("timestamp") is not None:
        return timestamp(data["timestamp"]), "data.timestamp"
    pre = object_or_empty(alert.get("predecoder")).get("timestamp")
    if isinstance(pre, str):
        return timestamp(pre, "fast" if "/" in pre else "syslog"), "predecoder.timestamp"
    log = alert.get("full_log")
    if not isinstance(log, str):
        return None, "missing"
    if match := SYSLOG.match(log):
        return timestamp(match[0], "syslog"), "full_log.syslog"
    if match := FAST.match(log):
        return timestamp(match[0], "fast"), "full_log.fast"
    if match := AUDIT.search(log, 0, 110):
        return float(match[1]), "full_log.audit"
    if match := ACCESS.search(log, 0, 240):
        return timestamp(match[1], "http"), "full_log.http"
    if match := EXIM.match(log):
        return timestamp(match[0], "exim"), "full_log.exim"
    if re.match(r"^\[[A-Z][a-z]{2} [A-Z][a-z]{2} ", log):
        return timestamp(log[5:32], "error"), "full_log.error"
    return None, "unparsed"


def fingerprint(payload):
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.blake2b(data, digest_size=16).digest()


@dataclass(frozen=True, slots=True)
class Alert:
    source: str
    producer: str
    rule: dict
    data: dict
    decoder: str | None
    observer: str
    src: str | None
    dst: str | None
    event_time: float | None
    observed_at: float | None
    available_at: float
    clock_origin: str
    clock_resolution: str
    arrival_seq: int
    alert_id: str
    dedup_key: bytes
    correlation_id: str


def string(value):
    return value if isinstance(value, str) and value else None


def adapt(alert, *, domain, partition, ordinal, clock=None, origin=None):
    alert = unwrap(alert)
    data = object_or_empty(alert.get("data"))
    rule = object_or_empty(alert.get("rule"))
    source = classify(alert, data)
    if source not in SOURCES:
        raise ValueError("unsupported_" + source)
    if not rule or not string(alert.get("location")):
        raise ValueError("invalid_wazuh_envelope")
    agent = object_or_empty(alert.get("agent"))
    observer = string(agent.get("ip")) or string(agent.get("id")) or "<observer_missing>"
    observed = timestamp(alert.get("timestamp")) if domain == "local" else None
    if domain == "ait":
        event_time, clock_origin = (clock, origin) if origin else original_clock(alert, data)
        available = event_time
    elif domain == "local":
        event_time = timestamp(data.get("timestamp")) if source == "suricata_eve" else None
        clock_origin = "wazuh.timestamp"
        available = observed
    else:
        raise ValueError("unsupported_clock_domain")
    if available is None:
        raise ValueError("missing_or_invalid_clock")
    # Both projections omit volatile Wazuh wrapper metadata. Native occurrences
    # require the original log and clock. EVE uses its embedded structured event.
    if source == "suricata_eve":
        payload = (source, observer, data)
    else:
        payload = (source, observer, alert["location"], event_time if domain == "ait" else observed,
                   alert.get("full_log") or alert.get("id"))
    dedup = fingerprint(payload)
    src = string(data.get("src_ip") if source == "suricata_eve" else data.get("srcip"))
    dst = string(data.get("dest_ip") if source == "suricata_eve" else data.get("dstip"))
    corr = fingerprint((partition, observer, source)).hex()
    return Alert(source, "wazuh+suricata" if source == "suricata_eve" else "wazuh", rule, data,
                 string(object_or_empty(alert.get("decoder")).get("name")), observer, src, dst,
                 event_time, observed, available, clock_origin, "source_precision", ordinal,
                 string(alert.get("id")) or "", dedup, corr)


class History:
    """Trailing 60/300-second windows with deterministic eviction."""
    def __init__(self, keys=256, per_key=12000):
        if keys < 1 or per_key < 1:
            raise ValueError("Invalid history bounds")
        self.keys = keys
        self.per_key = per_key
        self.buckets = OrderedDict()
        self.watermark = float("-inf")
        self.stats = Counter()

    def observe(self, alert, family):
        now = alert.available_at
        if now < self.watermark:
            self.stats["late"] += 1
            return (0, 0, 0, 0, 0, 0, 1)
        self.watermark = now
        for _ in range(len(self.buckets)):
            first = next(iter(self.buckets))
            if self.buckets[first][2] > now - 300:
                break
            self.buckets.popitem(last=False)
            self.stats["ttl_evicted"] += 1
        group = (alert.observer, alert.source)
        state = self.buckets.pop(group, None)
        if state is None:
            if len(self.buckets) >= self.keys:
                self.buckets.popitem(last=False)
                self.stats["key_evicted"] += 1
            short, long, family_counts, endpoints = deque(), deque(), Counter(), Counter()
        else:
            short, (long, family_counts, endpoints), _ = state
        while short and short[0] <= now - 60:
            short.popleft()
        while long and long[0][0] <= now - 300:
            self._remove(long, family_counts, endpoints)
        prior = (len(short), len(long), len(family_counts), now - long[-1][0] if long else 0,
                 int(len(short) >= 20), len(endpoints), int(not long))
        address = tuple({v for v in (alert.src, alert.dst) if v})
        short.append(now)
        if len(short) > self.per_key:
            short.popleft()
        long.append((now, family, address))
        family_counts[family] += 1
        endpoints.update(address)
        if len(long) > self.per_key:
            self._remove(long, family_counts, endpoints)
            self.stats["history_capped"] += 1
        self.buckets[group] = (short, (long, family_counts, endpoints), now)
        self.stats["cold"] += prior[-1]
        return prior

    @staticmethod
    def _remove(queue, families, endpoints):
        _, family, addresses = queue.popleft()
        for counter, items in ((families, (family,)), (endpoints, addresses)):
            for item in items:
                counter[item] -= 1
                if counter[item] == 0:
                    del counter[item]

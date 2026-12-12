"""Canonical behavioral routes. Identifiers are limited to lineage and state keys."""
from collections import Counter, OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from hashlib import blake2b
from ipaddress import ip_address
from math import isfinite, log1p
import re

from siem_ml.alerts import object_or_empty, timestamp, unwrap

from .features import Window

DNS = "dnsmasq_raw_query"
HTTP = "apache_raw_access"
ALERT = "suricata_eve_alert_only"
FULL = "suricata_eve_full"
SSH = "wazuh_native_ssh"

MONTHS = {month: number for number, month in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
HTTP_LINE = re.compile(
    r'^([^\s]+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}|-) (\d+|-)(?:\s|$)')
HTTP_CLOCK = re.compile(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-]\d{4})")
DNS_LINE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d)\s+"
                      r"(?:\S+\s+)?dnsmasq(?:\[\d+\])?: (.*)$")
QUERY = re.compile(r"^query\[([^\]\s]+)\]\s+(\S+)\s+from\s+(\S+)")
DNS_NAME = re.compile(r"^(?:query\[[^\]]+\]|forwarded|reply|cached|config|validation)\s+(\S+)")
WINDOWS = (60, 300)
MAX_KEYS = 512
MAX_EVENTS = 2048
RECENT = 8192
HTTP_METHODS = ("get", "post", "head", "put", "delete", "options", "patch", "connect", "trace")
DNS_TYPES = ("a", "aaaa", "ptr", "srv", "txt", "mx", "ns", "soa", "https", "svcb", "cname", "any", "ds", "dnskey")
PROTOCOLS = ("tcp", "udp", "sctp", "icmp", "icmpv6", "gre", "esp", "ip")
APPS = ("http", "http2", "tls", "dns", "ssh", "smtp", "ftp", "smb", "quic", "dhcp", "ntp", "failed")
EVENT_TYPES = ("alert", "flow", "dns", "http", "http2", "tls", "fileinfo", "ssh", "stats", "anomaly")
ICMP = {"icmp", "icmpv6"}
SCHEMA = "behavioral-features-1"


@dataclass(frozen=True, slots=True)
class Event:
    route: str
    observer: str
    scope: str
    event_time: float
    available_at: float
    clock_origin: str
    peer: str | None
    kind: str
    target: str | None
    port: int | None
    context: dict
    representation: str
    identity: tuple | None = None
    level: int | None = None
    alert_ref: str | None = None
    history_attribute: int | str | None = None


def address(value):
    return parsed_address(value) if isinstance(value, str) else None


@lru_cache(maxsize=16384)
def parsed_address(value):
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def token(value):
    return blake2b(value.encode(), digest_size=16).hexdigest()


def category(values, name, value, vocabulary, *, applicable=True):
    key = ("not_applicable" if not applicable else "missing" if value is None or value == ""
           else value.casefold() if isinstance(value, str) else "unknown")
    if key not in vocabulary + ("missing", "not_applicable"):
        key = "unknown"
    for choice in vocabulary + ("missing", "not_applicable", "unknown"):
        values[f"{name}_{choice}"] = int(key == choice)


def integer(value, limit):
    if type(value) is int:
        return value if 0 <= value <= limit else None
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        return integer(int(value), limit)
    return None


def numeric(values, name, value, limit, *, applicable=True, log=False):
    missing = value is None or value in ("", "-")
    parsed = integer(value, limit) if applicable else None
    values[name] = (log1p(parsed) if log else parsed) if parsed is not None else 0
    values[f"{name}_missing"] = int(applicable and missing)
    values[f"{name}_not_applicable"] = int(not applicable)
    values[f"{name}_invalid"] = int(applicable and not missing and parsed is None)
    return parsed


def peer_features(peer):
    return {"peer_missing": int(peer is None), "peer_ipv6": int(peer is not None and ":" in peer)}


@lru_cache(maxsize=8192)
def http_time(value):
    match = HTTP_CLOCK.fullmatch(value)
    if not match:
        return None
    day, month, year, hour, minute, second, offset = match.groups()
    try:
        base = datetime(int(year), MONTHS[month], int(day), int(hour), int(minute), int(second),
                        tzinfo=timezone.utc).timestamp()
        hours, minutes = int(offset[1:3]), int(offset[3:])
        if hours > 23 or minutes > 59:
            return None
        return base - (1 if offset[0] == "+" else -1) * (3600 * hours + 60 * minutes)
    except (KeyError, ValueError):
        return None


@lru_cache(maxsize=8192)
def dns_time(year, month, day, hour, minute, second):
    try:
        return datetime(year, MONTHS[month], int(day), int(hour), int(minute), int(second),
                        tzinfo=timezone.utc).timestamp()
    except (KeyError, ValueError):
        return None


def dns_record(text, year):
    match = DNS_LINE.match(text)
    return (dns_time(year, *match.groups()[:5]), match[6]) if match else (None, "")


def dns_target(body):
    match = DNS_NAME.match(body)
    return match[1].rstrip(".").casefold() if match else None


def dns_query_context(name, qtype, peer):
    values = peer_features(peer)
    category(values, "qtype", qtype, DNS_TYPES)
    labels = name.split(".") if name else []
    values.update(qname_length=log1p(len(name)), qname_labels=log1p(len(labels)),
                  max_label_length=log1p(max(map(len, labels), default=0)),
                  qname_missing=int(not name))
    return values


def parse_dns(text, observer, scope, year):
    at, body = dns_record(text, year)
    match = QUERY.match(body)
    if at is None or not match:
        return None
    qtype, name, client = match.groups()
    peer = address(client)
    name = name.rstrip(".").casefold()
    values = dns_query_context(name, qtype, peer)
    return Event(DNS, observer, scope, at, at, "dnsmasq_year_utc", peer, qtype.casefold(),
                 token(name) if name else None, None, values, "raw")


def parse_http(text, observer, scope):
    match = HTTP_LINE.match(text)
    if not match:
        return None
    host, clock, request, status, size = match.groups()
    at = http_time(clock)
    if at is None:
        return None
    peer = address(host)
    parts = request.split(maxsplit=2) if request != "-" else []
    method = parts[0] if parts else None
    target = parts[1] if len(parts) > 1 else None
    path, mark, _ = target.partition("?") if target else ("", "", "")
    values = peer_features(peer)
    category(values, "method", method, HTTP_METHODS)
    category(values, "status_family", status[0] if status != "-" else None, ("1", "2", "3", "4", "5"))
    numeric(values, "response_bytes", size, 2**63 - 1, log=True)
    values.update(request_target_missing=int(not target), path_depth=log1p(len([p for p in path.split("/") if p])),
                  has_query=int(bool(mark)), target_length=log1p(len(target or "")))
    return Event(HTTP, observer, scope, at, at, "apache_access_offset", peer,
                 (method or "").casefold() + ":" + status[0], token(path) if target else None, None, values, "raw")


def flow_id(value):
    if isinstance(value, str) and len(value) <= 40:
        try:
            number = Decimal(value)
            return int(number) if number.is_finite() and 0 <= number < 2**64 and number == int(number) else None
        except InvalidOperation:
            return None
    return integer(value, 2**64 - 1)


def parse_eve(record, observer=None, *, full=False, clock="source"):
    if clock not in ("source", "manager"):
        raise ValueError("unknown EVE clock policy")
    payload = unwrap(record)
    data = object_or_empty(payload.get("data"))
    wrapped = isinstance(data.get("event_type"), str)
    if not wrapped:
        data = payload
    if full and wrapped:
        return None
    kind = data.get("event_type")
    origin = timestamp(data.get("timestamp"))
    if not isinstance(kind, str) or origin is None or (not full and kind != "alert"):
        return None
    agent, rule = object_or_empty(payload.get("agent")), object_or_empty(payload.get("rule"))
    explicit = clock == "manager" and wrapped
    at = timestamp(payload.get("timestamp")) if explicit else origin
    observer = observer or agent.get("ip") or agent.get("id")
    if at is None or not isinstance(observer, str) or not observer:
        return None
    alert = object_or_empty(data.get("alert"))
    proto = data.get("proto")
    proto = proto.casefold() if isinstance(proto, str) else None
    proto = "icmpv6" if proto in ("ipv6-icmp", "icmp6") else proto
    peer, dest = address(data.get("src_ip")), address(data.get("dest_ip"))
    values = peer_features(peer)
    values["dest_missing"] = int(dest is None)
    category(values, "protocol", proto, PROTOCOLS, applicable=kind != "stats")
    category(values, "app_proto", data.get("app_proto"), APPS, applicable=kind != "stats")
    direction = data.get("direction")
    direction = {"toserver": "to_server", "toclient": "to_client"}.get(direction, direction) if isinstance(direction, str) else direction
    category(values, "direction", direction, ("to_server", "to_client"), applicable=kind != "stats")
    category(values, "action", alert.get("action"), ("allowed", "blocked"), applicable=kind == "alert")
    # Unknown/missing protocol is insufficient to declare ports inapplicable.
    ports = proto not in ICMP | {"gre", "esp", "ip"} and kind != "stats"
    numeric(values, "src_port", data.get("src_port"), 65535, applicable=ports, log=True)
    dst = numeric(values, "dest_port", data.get("dest_port"), 65535, applicable=ports, log=True)
    numeric(values, "icmp_type", data.get("icmp_type"), 255, applicable=proto in ICMP)
    numeric(values, "icmp_code", data.get("icmp_code"), 255, applicable=proto in ICMP)
    if full:
        flow = object_or_empty(data.get("flow"))
        category(values, "event_type", kind, EVENT_TYPES)
        category(values, "flow_state", flow.get("state"), ("new", "established", "closed", "bypassed"),
                 applicable=kind == "flow")
        for name in ("bytes_toserver", "bytes_toclient", "pkts_toserver", "pkts_toclient"):
            numeric(values, name, flow.get(name), 2**63 - 1, applicable=kind == "flow", log=True)
    fid, sid = flow_id(data.get("flow_id")), integer(alert.get("signature_id"), 2**32 - 1)
    # Retain the wire tuple for exact identity even when a port is inapplicable in X.
    src_wire, dst_wire = (integer(data.get(name), 65535) for name in ("src_port", "dest_port"))
    identity = (observer, round(origin * 1_000_000), fid, sid, proto, peer, src_wire, dest, dst_wire)
    if kind != "alert" or None in (fid, sid, proto, peer, dest):
        identity = None
    return Event(FULL if full else ALERT, observer, "eve", origin, at,
                 "wazuh.timestamp" if explicit else "eve.timestamp", peer, kind if full else (proto or "unknown"),
                 dest, dst, values, "wazuh" if wrapped else "eve", identity,
                 integer(rule.get("level"), 16) if wrapped else None,
                 payload.get("id") if wrapped and isinstance(payload.get("id"), str) else None)


def wazuh_route(record):
    try:
        payload = unwrap(record)
    except ValueError:
        return None
    location = payload.get("location")
    if isinstance(location, str) and location.endswith("suricata/fast.log"):
        return "suricata_fast"
    data = object_or_empty(payload.get("data"))
    if data.get("event_type") == "alert" or (isinstance(location, str) and location.endswith("suricata/eve.json")):
        return ALERT
    return SSH


def raw_event(route, text, observer, scope, *, year=None):
    if route == HTTP:
        return parse_http(text, observer, scope)
    if route == DNS and year is not None:
        return parse_dns(text, observer, scope, year)
    raise ValueError("raw route requires explicit source contract and DNS year")


def remap_observer(event, observer):
    return replace(event, observer=observer, identity=(observer, *event.identity[1:]) if event.identity else None)


class BehavioralHistory:
    """Bounded causal windows. Scope is one ordered observer/feed/logical source."""
    def __init__(self):
        self.start = None
        self.watermark = None
        self.incomplete_until = float("-inf")
        self.keys = OrderedDict()
        self.recent = OrderedDict()
        self.stats = Counter()

    def remember(self, event):
        if event.identity is None:
            return False
        key = token(repr(event.identity))
        if key in self.recent:
            self.recent.move_to_end(key)
            return True
        self.recent[key] = None
        if len(self.recent) > RECENT:
            self.recent.popitem(last=False)
        return False

    def observe(self, event, extras=None):
        if self.remember(event):
            self.stats["duplicate"] += 1
            return None, "duplicate"
        now = event.available_at
        if self.watermark is not None and now < self.watermark:
            self.incomplete_until = max(self.incomplete_until, self.watermark + 300)
            self.stats["late"] += 1
            return event.context, "late"
        self.watermark = now
        if self.start is None:
            self.start = now
        if event.peer is None:
            return event.context, "missing_entity"
        while self.keys and next(iter(self.keys.values()))[0] <= now - 300:
            self.keys.popitem(last=False)
        entry = self.keys.pop(event.peer, None)
        if entry is None:
            entry = (now, float("-inf"), Window(), Window())
            if len(self.keys) == MAX_KEYS:
                _, (last, _, _, _) = self.keys.popitem(last=False)
                self.incomplete_until = max(self.incomplete_until, last + 300)
                self.stats["key_evicted"] += 1
        _, cap_until, short, long = entry
        values = dict(event.context)
        for secs, window in zip(WINDOWS, (short, long)):
            window.trim(now - secs, MAX_EVENTS)
            count = len(window.events)
            values.update({f"prior_count_{secs}s": log1p(count), f"prior_rate_{secs}s": log1p(count / secs),
                           f"prior_target_diversity_{secs}s": log1p(len(window.outcomes) - int(None in window.outcomes)),
                           f"prior_port_diversity_{secs}s": log1p(len(window.processes) - int(None in window.processes)),
                           f"prior_kind_diversity_{secs}s": log1p(len(window.kinds)),
                           f"prior_kind_ratio_{secs}s": window.kinds[event.kind] / count if count else 0,
                           f"prior_repeat_ratio_{secs}s": window.outcomes[event.target] / count if count and event.target else 0})
        values.update(has_prior=int(bool(long.events)), gap_seconds=log1p(now - long.events[-1][0]) if long.events else 0)
        if extras is not None:
            extras(values, short, long)
        warm = now >= max(self.start + 300, self.incomplete_until, cap_until)
        if len(long.events) == MAX_EVENTS:
            cap_until = long.events[0][0] + 300
            self.stats["event_cap_hit"] += 1
        attribute = event.port if event.history_attribute is None else event.history_attribute
        item = (now, event.kind, event.target, attribute)
        for window in (short, long):
            window.events.append(item)
            window.kinds[event.kind] += 1
            window.outcomes[event.target] += 1
            window.processes[attribute] += 1
            window.trim(float("-inf"), MAX_EVENTS)
        self.keys[event.peer] = (now, cap_until, short, long)
        return values, "warm" if warm else "history_incomplete"


def columns(route, candidate):
    # Build stable column order from static adapter vocabularies, independent of observed data.
    if route in CONTRACTS:
        return CONTRACTS[route][candidate]
    from .alert_behavior import ALERT_CONTRACTS
    from .generalized import GENERALIZED_CONTRACTS
    from .native_behavior import NATIVE_CONTRACTS
    return (ALERT_CONTRACTS | NATIVE_CONTRACTS | GENERALIZED_CONTRACTS)[route][candidate]


def vector(values, route, candidate):
    result = [float(values[name]) for name in columns(route, candidate)]
    if not all(isfinite(x) and x >= 0 for x in result):
        raise ValueError("invalid behavioral vector")
    return result


def make_contracts():
    examples = [
        parse_dns("Jan 1 00:00:00 dnsmasq[1]: query[A] example.test from 192.0.2.1", "fixture", "dns", 2022),
        parse_http('192.0.2.1 - - [01/Jan/2022:00:00:00 +0000] "GET / HTTP/1.1" 200 12', "fixture", "http"),
    ]
    for full in (False, True):
        examples.append(parse_eve({"timestamp": "2022-01-01T00:00:00Z", "event_type": "alert",
                                   "src_ip": "192.0.2.1"}, "fixture", full=full))
    result = {}
    for example in examples:
        values, _ = BehavioralHistory().observe(example)
        result[example.route] = {"context": tuple(example.context), "context_history": tuple(values)}
    return result


CONTRACTS = make_contracts()

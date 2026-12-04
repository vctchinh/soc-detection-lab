"""Allowlisted feature extractors and serializable model contracts."""
from dataclasses import dataclass
import re

import numpy as np

from .alerts import object_or_empty
from .common import digest_json

MISSING = "<missing>"
NOT_APPLICABLE = "<not_applicable>"
FIELDS = {}


def register_feature(name, function, dtype, unit, definition, sources="native + suricata_eve"):
    if name in FIELDS or dtype not in {"integer", "float", "category"}:
        raise ValueError("Invalid or duplicate feature registration")
    missing = "explicit category" if dtype == "category" else "minus one"
    FIELDS[name] = (function, dict(dtype=dtype, unit=unit, definition=definition, sources=sources,
                                   missing=missing, availability="current or previously observed", version=1))


def category(value, valid=None):
    if not isinstance(value, str):
        return MISSING
    value = value.lower().strip()
    if valid is not None:
        return value if value in valid else ("other" if value else MISSING)
    return value if re.fullmatch(r"[a-z0-9][a-z0-9_+.-]{0,47}", value) else MISSING


def number(value, max_value):
    if isinstance(value, str):
        value = int(value) if value.isascii() and value.isdigit() and len(value) <= 10 else None
    return value if type(value) is int and 0 <= value <= max_value else -1


def port(value):
    n = number(value, 65535)
    if n < 0:
        return MISSING
    return "zero" if not n else "well_known" if n < 1024 else "registered" if n < 49152 else "dynamic"


def status(value):
    n = number(value, 599)
    return f"{n // 100}xx" if n >= 100 else MISSING


def group(rule):
    groups = rule.get("groups")
    if isinstance(groups, list):
        for family, pattern in (("auth", "authentication"), ("web", "web"), ("system", "syslog"),
                                ("network", "suricata"), ("audit", "audit")):
            if any(isinstance(g, str) and pattern in g.lower() for g in groups):
                return family
        return "other"
    return MISSING


def ident(value, namespace):
    value = number(value, 2**32 - 1)
    return f"{namespace}:{value}" if value >= 0 else MISSING


@dataclass(slots=True)
class View:
    alert: object
    http: dict
    signature: dict
    history: tuple


def eve(view, field, transform):
    return transform(view.alert.data.get(field)) if view.alert.source == "suricata_eve" else NOT_APPLICABLE


for name, func, unit, description in (
    ("source", lambda v: v.alert.source, "enum", "Canonical alert source"),
    ("protocol", lambda v: eve(v, "proto", lambda x: category(x, {"tcp", "udp", "icmp", "ipv6-icmp", "sctp"})),
     "enum", "Transport protocol in a structured EVE record"),
    ("dst_port_bucket", lambda v: eve(v, "dest_port", port), "port range", "EVE destination port range"),
    ("app_protocol", lambda v: eve(v, "app_proto", lambda x: category(
        x, {"http", "http2", "tls", "dns", "ssh", "smtp", "imap", "ftp", "smb", "quic", "failed"})),
     "enum", "Allowlisted EVE application protocol"),
    ("http_method", lambda v: category(v.http.get("http_method"),
            {"get", "post", "head", "put", "delete", "patch", "connect", "options", "trace"}),
     "enum", "HTTP method"),
    ("http_status_family", lambda v: status(v.http.get("status")), "status family", "HTTP response status range"),
    ("rule_id", lambda v: ident(v.alert.rule.get("id"), "wazuh"), "namespaced ID", "Wazuh rule ID"),
    ("rule_group_family", lambda v: group(v.alert.rule), "enum", "Allowlisted Wazuh group family"),
    ("signature_id", lambda v: ident(v.signature.get("signature_id"), "suricata")
        if v.alert.source == "suricata_eve" else NOT_APPLICABLE, "namespaced ID", "Suricata signature ID"),
):
    register_feature(name, func, "category", unit, description)

for name, func, unit, description in (
    ("has_network_tuple", lambda v: int(v.alert.source == "suricata_eve"
         and bool(v.alert.src and v.alert.dst) and number(v.alert.data.get("src_port"), 65535) >= 0
         and number(v.alert.data.get("dest_port"), 65535) >= 0 and bool(v.alert.data.get("proto"))),
     "flag", "Presence of EVE endpoints, ports and protocol"),
    ("has_http", lambda v: int(bool(v.http)), "flag", "HTTP structure present"),
    ("has_dns", lambda v: int(isinstance(v.alert.data.get("dns"), dict)), "flag", "DNS structure present"),
    ("rule_level", lambda v: number(v.alert.rule.get("level"), 16), "Wazuh level", "Wazuh rule severity"),
    ("signature_severity", lambda v: number(v.signature.get("severity"), 255), "Suricata level", "Suricata severity"),
):
    register_feature(name, func, "integer", unit, description)

HISTORY_FIELDS = ("prior_60s", "prior_300s", "distinct_families", "previous_gap", "burst", "endpoint_diversity", "cold")
for i, name in enumerate(HISTORY_FIELDS):
    unit = "seconds" if name == "previous_gap" else "flag" if name in {"cold", "burst"} else "count"
    register_feature(name, lambda v, i=i: v.history[i], "float" if unit == "seconds" else "integer",
                     unit, "Prior canonical stream, before current alert insertion")


def extract(alert, state, names):
    data = alert.data
    http = object_or_empty(data.get("http"))
    if not http and "protocol" in data and "url" in data:
        # Native web decoder fields are intentionally reduced to status/method.
        http = {"status": data.get("id"), "http_method": data.get("method")}
    family = ("http" if http else "dns" if isinstance(data.get("dns"), dict) else alert.source)
    history = state.observe(alert, family) if state is not None else (0,) * len(HISTORY_FIELDS)
    view = View(alert, http, object_or_empty(data.get("alert")), history)
    return tuple(FIELDS[name][0](view) for name in names)


@dataclass(frozen=True)
class Contract:
    name: str
    version: str
    columns: tuple
    fields: dict
    transform_version: str = "nonnegative-log1p-missing-sentinel-v1"

    def __post_init__(self):
        if (not self.version or self.transform_version != "nonnegative-log1p-missing-sentinel-v1"
                or len(self.columns) != len(set(self.columns)) or not self.columns
                or any(k not in FIELDS or self.fields.get(k) != FIELDS[k][1] for k in self.columns)):
            raise ValueError("Unknown features, contract version or schema")

    def snapshot(self):
        return {"name": self.name, "version": self.version, "columns": list(self.columns),
                "fields": self.fields, "transform_version": self.transform_version}

    @property
    def digest(self):
        return digest_json(self.snapshot())

    @classmethod
    def from_snapshot(cls, data):
        return cls(**(data | {"columns": tuple(data["columns"])}))

    def transform(self, table):
        result = {}
        for key in self.columns:
            values = table[key]
            if self.fields[key]["dtype"] != "category":
                values = np.asarray(values, dtype=np.float32)
                if not np.isfinite(values).all() or (values < -1).any():
                    raise ValueError("Invalid numeric feature")
                values = np.where(values < 0, -1, np.log1p(np.maximum(values, 0)))
            result[key] = values
        return result


def contracts(config):
    return {name: Contract(name, config["version"], tuple(keys), {k: FIELDS[k][1] for k in keys})
            for name, keys in config["sets"].items()}

"""Wire-DNS telemetry contract, separate from resolver query logs and alert feeds."""
from dataclasses import dataclass
from math import log1p

from siem_ml.alerts import object_or_empty, timestamp

from .behavior import (DNS_TYPES, PROTOCOLS, BehavioralHistory, Event, address, category, dns_query_context,
                       flow_id, integer, peer_features, token)

ROUTE = "suricata_eve_dns_query"
SCHEMA = "suricata-eve-dns-query-1"


@dataclass(frozen=True, slots=True)
class DnsWire:
    version: int | None
    kind: str
    event_time: float | None
    client: str | None
    resolver: str | None
    protocol: str | None
    client_port: int | None
    resolver_port: int | None
    flow: int | None
    message_id: int | None
    tx_id: int | None
    questions: tuple
    answers: int | None
    rcode: str | None


def questions(entries):
    if not isinstance(entries, list):
        return ()
    result = []
    for row in entries:
        row = object_or_empty(row)
        name, kind = row.get("rrname"), row.get("rrtype")
        if isinstance(name, str) and isinstance(kind, str) and kind:
            result.append((name.rstrip(".").casefold(), kind.casefold()))
    return tuple(result)


def parse(record):
    record = object_or_empty(record)
    if record.get("event_type") != "dns":
        return None
    data = object_or_empty(record.get("dns"))
    kind = data.get("type")
    at = timestamp(record.get("timestamp"))
    src, dst = address(record.get("src_ip")), address(record.get("dest_ip"))
    sport, dport = (integer(record.get(key), 65535) for key in ("src_port", "dest_port"))
    proto = record.get("proto")
    proto = proto.casefold() if isinstance(proto, str) else None
    version = data.get("version")
    if kind in ("query", "answer") and (version is None or type(version) is int and version == 2):
        # v2's top-level tuple keeps the request orientation even for answers.
        version, direction = 2, "request" if kind == "query" else "response"
        q = questions([data])
    elif kind in ("request", "response") and type(version) is int and version == 3:
        direction, q = kind, questions(data.get("queries"))
        if direction == "response":
            src, dst, sport, dport = dst, src, dport, sport
    else:
        version, direction, q = None, "unsupported", ()
    answers = data.get("answers")
    rcode = data.get("rcode")
    return DnsWire(version, direction, at, src, dst, proto, sport, dport, flow_id(record.get("flow_id")),
                   integer(data.get("id"), 65535), integer(data.get("tx_id"), 2**64 - 1), q,
                   len(answers) if isinstance(answers, list) else None,
                   rcode.casefold() if isinstance(rcode, str) and direction == "response" else None)


def raw_context_projection(wire):
    """Compare context encoding for one complete question, without enabling raw-model scoring."""
    if wire.kind != "request" or len(wire.questions) != 1:
        return None
    return dns_query_context(*wire.questions[0], wire.client)


def query_event(wire, observer):
    if (wire is None or wire.kind != "request" or wire.event_time is None
            or not wire.client or not wire.resolver or not wire.questions or not observer):
        return None
    kinds = {kind for _, kind in wire.questions}
    names = tuple(name for name, _ in wire.questions)
    first_kind = next(iter(kinds)) if len(kinds) == 1 else "mixed"
    values = peer_features(wire.client)
    category(values, "protocol", wire.protocol, PROTOCOLS)
    category(values, "qtype", first_kind, DNS_TYPES + ("mixed",))
    values.update(question_count=log1p(len(wire.questions)), qtype_diversity=log1p(len(kinds)),
                  max_name_length=log1p(max(map(len, names))),
                  max_label_length=log1p(max(len(label) for name in names for label in name.split("."))),
                  root_question=int(any(not name for name in names)),
                  resolver_port_missing=int(wire.resolver_port is None),
                  resolver_dns_port=int(wire.resolver_port == 53))
    identifier = None
    if wire.flow is not None and wire.tx_id is not None:
        identifier = (observer, wire.version, wire.event_time, wire.flow, wire.tx_id,
                      wire.client, wire.client_port, wire.resolver, wire.resolver_port, wire.questions)
    scope = f"eve-dns-v{wire.version}"
    return Event(ROUTE, observer, scope, wire.event_time, wire.event_time, "eve.timestamp", wire.client,
                 first_kind, token(repr(wire.questions)), wire.resolver_port, values, "eve", identifier)


def contract():
    event = query_event(DnsWire(2, "request", 0.0, "192.0.2.1", "192.0.2.2", "udp", 12345, 53, 1, 5, 0,
                               (("example.test", "a"),), None, None), "schema")
    history, _ = BehavioralHistory().observe(event)
    return {"schema": SCHEMA, "route": ROUTE, "observation": "one native EVE request per JSON record",
            "state": "sensor × DNS schema version/collector × client; 60s/300s pre-insert",
            "clock": "EVE event-time proxy; microsecond precision as supplied",
            "response_policy": "separate response coverage only; no enrichment of earlier requests",
            "columns": {"context": list(event.context), "context_history": list(history)}}

"""Entity resolution. Identifiers are KEYS for state lookup only, never feature values.

Suricata alerts belong to the internal endpoint, preferring the destination.
Native Wazuh alerts belong to the reporting agent.
"""
from dataclasses import dataclass
from ipaddress import ip_address, ip_network

from siem_ml.features import number
from ..features_v2 import auth_outcome, family

MISSING_OBSERVER = "<observer_missing>"
DEFAULT_INTERNAL_NETWORKS = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def is_internal(value, networks):
    if value is None:
        return False
    try:
        address = ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in networks)


@dataclass(frozen=True, slots=True)
class Entities:
    host: str | None
    src: str | None
    pair: tuple | None
    sensor: str | None
    family: str
    rule_key: str
    dst_port: int | None
    auth: str
    source_kind: str
    direction: str


def resolve(alert, internal_networks=DEFAULT_INTERNAL_NETWORKS):
    networks = tuple(ip_network(net) if isinstance(net, str) else net for net in internal_networks)
    observer = None if alert.observer == MISSING_OBSERVER else alert.observer
    src = alert.src
    if alert.source == "suricata_eve":
        sensor = observer
        src_internal = is_internal(src, networks)
        if is_internal(alert.dst, networks):
            host = alert.dst
            direction = "internal" if src_internal else "inbound"
        elif src_internal:
            host, src = src, alert.dst
            direction = "outbound"
        else:
            host, direction = None, "external"
        port = number(alert.data.get("dest_port"), 65535)
    else:
        host, sensor = observer, None
        direction = "n/a"
        port = number(alert.data.get("dstport"), 65535)
    if src is not None and src == host:
        src = None
    rule_id = alert.rule.get("id")
    return Entities(
        host=host, src=src, pair=(src, host) if src and host else None, sensor=sensor,
        family=family(alert), rule_key=f"{alert.source}:{rule_id}",
        dst_port=port if port is not None and port >= 0 else None,
        auth=auth_outcome(alert), source_kind=alert.source, direction=direction)

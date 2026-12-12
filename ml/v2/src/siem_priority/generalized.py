"""Common Manager-alert context and causal history for separate Host and Network models."""
from collections import Counter, OrderedDict
from dataclasses import dataclass
from math import log1p
import re

from siem_ml.alerts import classify, object_or_empty, string, timestamp, unwrap

from .alert_behavior import model_group, project
from .behavior import BehavioralHistory, Event, category, integer, numeric, token
from .ssh import account_name, parse_ssh, peer_address

HOST = "wazuh_generalized_host"
NETWORK = "wazuh_generalized_network"
SHADOW_SCHEMA = "wazuh-generalized-alert-shadow-1"
CONTRACT = "wazuh-generalized-alert-features-1"
CLOCK = "manager_alert_time_in_arrival_order"
MAX_OBSERVERS = 64
HOST_GROUPS = ("host_access", "web_service", "mail_service", "system_security", "file_integrity", "system_activity")
NETWORK_GROUPS = ("tcp", "udp", "icmp", "icmpv6")
PAM_SERVICE = re.compile(r"\bpam_\w+\(([\w-]+):(auth|session|account)\)")
COMMAND = re.compile(r"(?:^|\s)(sudo|su)(?:\[\d+\])?:")
WEB = ("apache", "nginx", "web", "modsecurity", "wordpress", "iis")
MAIL = ("dovecot", "postfix", "exim", "horde", "sendmail", "spamassassin")
AUTH = ("sshd", "sshd-session", "sshd-auth", "pam", "sudo", "su", "login", "systemd")
ATTRIBUTES = ("present", "missing", "invalid", "not_applicable")
HTTP_METHODS = ("get", "post", "head", "put", "delete", "options", "patch", "connect", "trace")
FLOW_COUNTERS = ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient")
HISTORY_NAMES = ("prior_agent_count", "prior_agent_rate", "prior_same_rule", "prior_same_rule_ratio",
                 "prior_rule_diversity", "prior_rule_group_set_diversity", "prior_entity_count",
                 "prior_entity_ratio", "prior_entity_diversity")
HISTORY_COLUMNS = tuple(f"{field}_{sec}s" for sec in (60, 300) for field in HISTORY_NAMES) + (
    "has_prior", "gap_seconds",
)


@dataclass(frozen=True, slots=True)
class AlertProjection:
    family: str
    group: str | None
    event: Event | None
    reason: str | None = None


def agent_key(payload):
    agent = object_or_empty(payload.get("agent"))
    manager = string(object_or_empty(payload.get("manager")).get("name"))
    identity = string(agent.get("id")) or string(agent.get("ip"))
    return f"{manager or ''}/{identity}" if identity is not None else None


def alert_clock(payload):
    at = timestamp(payload.get("timestamp"))
    return at if at is not None else timestamp(payload.get("@timestamp"))


def source_fields(payload):
    decoder = string(object_or_empty(payload.get("decoder")).get("name"))
    program = string(object_or_empty(payload.get("predecoder")).get("program_name"))
    groups = object_or_empty(payload.get("rule")).get("groups")
    labels = tuple(sorted({g.casefold() for g in groups if isinstance(g, str) and g})) if isinstance(groups, list) else ()
    return decoder.casefold() if decoder else "", program.casefold() if program else "", labels


def host_family(payload, decoder, program, groups, log):
    if isinstance(payload.get("syscheck"), dict) or decoder.startswith(("syscheck", "ossec-syscheck")) or "syscheck" in groups:
        return "file_integrity", "file_integrity", None
    pam = PAM_SERVICE.search(log) if decoder == "pam" or program in AUTH or "pam_unix(" in log else None
    service = pam[1].casefold() if pam else ""
    if any(item.startswith(MAIL) for item in (decoder, program, service)) or any(g.startswith(MAIL) for g in groups):
        return "mail_service", "mail_service", None
    if any(item.startswith(WEB) for item in (decoder, program)) or any(g.startswith(WEB) for g in groups):
        return "web_service", "web_service", None
    if decoder in AUTH or program in AUTH or service.startswith(("sshd", "sudo", "su", "login", "systemd")) or COMMAND.search(log):
        ssh = parse_ssh(payload)
        return "host_access", "ssh" if ssh or service.startswith("sshd") else "privileged" if (
            decoder in ("sudo", "su") or program in ("sudo", "su") or service in ("sudo", "su", "sudo-i", "su-l")
        ) else "local_authentication", ssh
    if decoder in ("ossec", "rootcheck", "auditd", "kernel", "apparmor") or program in (
        "kernel", "auditd", "apparmor"
    ) or any(g in ("rootcheck", "audit", "apparmor", "ossec") for g in groups):
        return "system_security", "system_security", None
    if decoder.startswith(("dpkg", "apt", "yum", "systemd", "freshclam", "clamd")) or program in (
        "systemd", "dpkg", "freshclam"
    ) or any(g in ("dpkg", "systemd", "package", "virus") for g in groups):
        return "system_activity", "system_activity", None
    return "other_native", "other_native", None


def field_state(values, name, raw, parsed, applicable):
    state = ("not_applicable" if not applicable else "present" if parsed is not None
             else "missing" if raw is None or raw == "" else "invalid")
    values.update({f"{name}_{item}": int(state == item) for item in ATTRIBUTES})


def common_context(decoder, program, groups, data, log):
    return {"has_decoder": int(bool(decoder)), "has_program": int(bool(program)),
            "has_source_message": int(bool(log)), "rule_group_count": log1p(len(groups)),
            "decoded_field_count": log1p(len(data))}


def host_context(values, group, kind, ssh, data, log, groups):
    actor_value = (ssh.account if ssh else None) or data.get("dstuser") or data.get("srcuser") or data.get("user")
    peer_value = (ssh.peer if ssh else None) or data.get("srcip") or data.get("src_ip")
    actor, peer = account_name(actor_value), peer_address(peer_value)
    auth_applicable = group in ("host_access", "mail_service")
    field_state(values, "account", actor_value, actor, auth_applicable or actor_value is not None)
    field_state(values, "peer", peer_value, peer,
                group in ("host_access", "web_service", "mail_service") or peer_value is not None)
    session = ssh.session_action if ssh else None
    outcome = ssh.outcome if ssh else None
    if auth_applicable and outcome is None:
        body = log.casefold()
        if "session opened" in body:
            session = "opened"
        elif "session closed" in body:
            session = "closed"
        if session is None:
            if "authentication_failed" in groups or "authentication_failures" in groups or "authentication failure" in body:
                outcome = "failure"
            elif "authentication_success" in groups:
                outcome = "success"
    category(values, "authentication", outcome, ("success", "failure", "incomplete"),
             applicable=auth_applicable and session is None)
    category(values, "session", session, ("opened", "closed"), applicable=group == "host_access" and outcome is None)
    values["privileged_operation"] = int(kind == "privileged")
    code = integer(data.get("status") or data.get("id"), 599) if group == "web_service" else None
    status = f"{code // 100}xx" if code is not None and code >= 100 else None
    category(values, "http_status_family", status, ("1xx", "2xx", "3xx", "4xx", "5xx"),
             applicable=group == "web_service")
    category(values, "http_method", data.get("method") or data.get("protocol"), HTTP_METHODS,
             applicable=group == "web_service")
    return actor, peer


def network_context_values(values, proto, data):
    category(values, "transport", proto, NETWORK_GROUPS)
    category(values, "eve_action", object_or_empty(data.get("alert")).get("action"), ("allowed", "blocked"))
    applicable = proto in ("tcp", "udp")
    for name in ("src_port", "dest_port"):
        port = integer(data.get(name), 65535) if applicable else None
        field_state(values, name, data.get(name), port, applicable)
        values[f"{name}_well_known"] = int(port is not None and port < 1024)
        values[f"{name}_dynamic"] = int(port is not None and port >= 49152)
    for name in FLOW_COUNTERS:
        numeric(values, name, object_or_empty(data.get("flow")).get(name), 2**63 - 1, applicable=applicable, log=True)
    numeric(values, "icmp_type", data.get("icmp_type"), 255, applicable=proto in ("icmp", "icmpv6"))
    numeric(values, "icmp_code", data.get("icmp_code"), 255, applicable=proto in ("icmp", "icmpv6"))


def project_alert(record):
    """Canonical Manager envelope. Raw streams and paired fast.log entries stay out of history."""
    try:
        p = unwrap(record)
    except ValueError:
        return AlertProjection("invalid_record", None, None, "invalid_wazuh_record")
    if not isinstance(p.get("rule"), dict) or not string(p.get("location")):
        return AlertProjection("invalid_envelope", None, None, "invalid_wazuh_envelope")
    data = object_or_empty(p.get("data"))
    source = classify(p, data)
    if source not in ("native", "suricata_eve"):
        return AlertProjection(source, None, None, "unsupported_manager_alert_source")
    observer, at = agent_key(p), alert_clock(p)
    decoder, program, groups = source_fields(p)
    log = string(p.get("full_log")) or ""
    values = common_context(decoder, program, groups, data, log)
    wire_id, reason = None, None
    if source == "suricata_eve":
        _, family, network_event = project(p)
        group = model_group(network_event) if network_event else None
        if network_event is None:
            return AlertProjection(family, None, None, "unsupported_network_envelope_or_protocol")
        route = NETWORK
        network_context_values(values, network_event.kind, data)
        if group is None:
            reason = "unsupported_network_envelope_or_protocol"
        actor, peer = None, network_event.peer
        wire_id = network_event.identity[1:] if network_event.identity else None
    else:
        route = HOST
        group, family, ssh = host_family(p, decoder, program, groups, log)
        if group not in HOST_GROUPS:
            reason = "unsupported_native_family"
        actor, peer = host_context(values, group, family, ssh, data, log, groups)
    if at is None:
        return AlertProjection(family, group, None, "missing_manager_clock")
    # Host and Network share the observer window. Rule and entity tokens remain state keys.
    rule = str(p["rule"].get("id", ""))
    pattern = token(repr((route, group, rule or decoder or program)))
    entity = (token(repr(("peer", peer))) if peer else token(repr(("account", actor))) if actor else None)
    alert_id = string(p.get("id"))
    identity = (route, wire_id) if wire_id else (route, alert_id, at) if alert_id else None
    event = Event(route, observer or "", "manager", at, at, CLOCK, observer, pattern,
                  entity, None, values, "wazuh", identity, alert_ref=alert_id,
                  history_attribute=token(repr(groups)) if groups else None)
    return AlertProjection(family, group if reason is None else None, event, reason)


def history_columns(kind, entity, values, short, long):
    for sec, window in ((60, short), (300, long)):
        total, same = len(window.events), window.kinds[kind]
        repeats = window.outcomes[entity] if entity else 0
        features = (log1p(total), log1p(total / sec), log1p(same), same / total if total else 0,
                    log1p(len(window.kinds)), log1p(len(window.processes) - int(None in window.processes)),
                    log1p(repeats), repeats / total if total else 0,
                    log1p(len(window.outcomes) - int(None in window.outcomes)))
        values.update({f"{name}_{sec}s": item for name, item in zip(HISTORY_NAMES, features)})


class SharedHistory:
    """Single bounded history per Manager observer, scoped to one acquisition."""
    def __init__(self, scopes=None):
        self.scopes = OrderedDict() if scopes is None else scopes
        self.stats = Counter()

    def features(self, projected):
        event = projected.event
        if event is None:
            return None, "unavailable"
        if not event.observer:
            return event.context, "missing_entity"
        key = ("manager", event.observer)
        state = self.scopes.pop(key, None)
        if state is None:
            if len(self.scopes) == MAX_OBSERVERS:
                self.scopes.popitem(last=False)
                self.stats["observer_evicted"] += 1
            state = BehavioralHistory()
        prior_stats = state.stats.copy()
        values, status = state.observe(event, lambda vals, a, b: history_columns(event.kind, event.target, vals, a, b))
        self.scopes[key] = state
        self.stats.update(state.stats - prior_stats)
        return values, status


def contracts():
    common = common_context("", "", (), {}, "")
    host = dict(common)
    host_context(host, "host_access", "ssh", None, {}, "", ())
    network = dict(common)
    network_context_values(network, "tcp", {})
    return {HOST: {"context": tuple(host), "history": HISTORY_COLUMNS, "context_history": tuple(host) + HISTORY_COLUMNS},
            NETWORK: {"context": tuple(network), "context_history": tuple(network) + HISTORY_COLUMNS}}


GENERALIZED_CONTRACTS = contracts()


def contract_document():
    return {"version": CONTRACT, "routes": {route: {name: list(cols) for name, cols in features.items()}
                                          for route, features in GENERALIZED_CONTRACTS.items()},
            "groups": {HOST: list(HOST_GROUPS), NETWORK: list(NETWORK_GROUPS)}, "clock": CLOCK,
            "history": {"scope": "acquisition and Manager/agent; Host and Network share the observer window",
                        "warm_seconds": 300, "window_seconds": [60, 300], "max_observers": MAX_OBSERVERS,
                        "entity": "normalized remote peer if present, otherwise account; identifiers hashed in state only",
                        "rule_group_diversity": "distinct sets of rule groups among prior alerts",
                        "availability": "warm/cold/late/missing tracked separately; only warm rows reach history candidates",
                        "cross_domain": "prior same observer/peer is activity evidence, not an incident correlation",
                        "ordering": "read prior arrivals before insertion; future-time or late rows do not enter history"},
            "context": {"counts": "log1p", "categories": "fixed one-hot", "flow_age": "excluded from generalized Network",
                        "icmp_ports_and_flow": "not applicable", "severity": "Hybrid Priority Engine only"},
            "excluded_from_X": ["rule identity", "host/agent identity", "IP address", "account identity",
                                "absolute timestamp", "rule level", "dataset identity", "labels"]}

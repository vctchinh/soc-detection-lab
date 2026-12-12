"""Experimental Wazuh-alert projections with versioned alert-only contracts."""
from dataclasses import replace
from math import log1p
import re

from siem_ml.alerts import classify, object_or_empty, timestamp, unwrap

from .behavior import BehavioralHistory, Event, category, numeric, parse_eve, peer_features, token
from .ssh import parse_ssh

NETWORK = "wazuh_eve_experimental"
AUTH = "wazuh_native_auth_experimental"
PRIVILEGE = "wazuh_native_privilege_experimental"
ROUTES = (NETWORK, AUTH, PRIVILEGE)
CLOCKS = {NETWORK: "embedded_eve_event_time_in_input_order",
          AUTH: "manager_timestamp_or_ads_export_proxy", PRIVILEGE: "manager_timestamp_or_ads_export_proxy"}
PRIV_PROGRAM = re.compile(r"(?:^|\s)(sudo|su)\[?\d*\]?:\s")
PRIV_ACCOUNT = re.compile(r"(?:\bfor user |\bUSER=)([^\s;()]+)")


def host_family(payload):
    decoder = object_or_empty(payload.get("decoder")).get("name")
    program = object_or_empty(payload.get("predecoder")).get("program_name")
    text = payload.get("full_log")
    text = text if isinstance(text, str) else ""
    if parse_ssh(payload) is not None:
        return AUTH, "ssh"
    if decoder in ("sudo", "su") or program in ("sudo", "su") or PRIV_PROGRAM.search(text):
        return PRIVILEGE, "privileged"
    if isinstance(payload.get("syscheck"), dict) or decoder in ("syscheck", "ossec", "ossec-syscheck"):
        return None, "file_integrity_or_manager" if isinstance(payload.get("syscheck"), dict) or decoder != "ossec" else "system_security"
    if program in ("dovecot", "HORDE", "postfix", "exim") or decoder in ("dovecot", "postfix", "exim"):
        return None, "mail_host_alert"
    if isinstance(decoder, str) and decoder.startswith(("web", "apache", "nginx", "modsecurity")):
        return None, "web_security"
    if decoder in ("pam", "rootcheck", "auditd", "systemd") or program in ("systemd", "login", "auth"):
        return None, "system_security"
    return None, "other_native"


def native_event(payload, route):
    at = timestamp(payload.get("timestamp"))
    if at is None:
        at = timestamp(payload.get("@timestamp"))
    agent = object_or_empty(payload.get("agent"))
    observer = agent.get("ip") or agent.get("id")
    if at is None or not isinstance(observer, str) or not observer:
        return None
    if route == AUTH:
        auth = parse_ssh(payload)
        if auth is None:
            return None
        lifecycle = auth.session_action
        event_type = auth.outcome or (f"session_{lifecycle}" if lifecycle else "other")
        features = peer_features(auth.peer)
        features["account_missing"] = int(auth.account is None)
        category(features, "outcome", auth.outcome, ("success", "failure", "incomplete"),
                 applicable=event_type not in ("session_opened", "session_closed"))
        category(features, "lifecycle", lifecycle, ("opened", "closed"), applicable=auth.outcome is None)
        category(features, "method", auth.method, ("password", "publickey", "keyboard-interactive", "keyboard-interactive/pam"),
                 applicable=auth.outcome is not None)
        target, port = auth.account, auth.peer_port
    else:
        text = payload.get("full_log")
        text = text if isinstance(text, str) else ""
        body = text.casefold()
        if "session opened" in body:
            event_type = "session_opened"
        elif "session closed" in body:
            event_type = "session_closed"
        elif "authentication failure" in body or "incorrect password" in body:
            event_type = "failure"
        elif "command=" in body:
            event_type = "privileged_action"
        else:
            event_type = "other"
        account = PRIV_ACCOUNT.search(text)
        program = PRIV_PROGRAM.search(text)
        features = {"account_missing": int(account is None)}
        category(features, "program", program[1] if program else None, ("sudo", "su"))
        category(features, "lifecycle", event_type, ("session_opened", "session_closed", "failure", "privileged_action", "other"))
        target, port = account[1] if account else None, None
    # Wazuh observation id guards copied wrappers; accounts stay in state only.
    reference = payload.get("id")
    identity = (observer, reference) if isinstance(reference, str) and reference else None
    # The host bucket supports host-level account diversity.
    return Event(route, observer, "host", at, at, CLOCKS[route], observer, event_type,
                 token(target) if target else None, port, features, "wazuh", identity)


def network_context(event, data):
    values = {key: value for key, value in event.context.items()
              if not key.startswith(("app_proto_", "direction_"))}
    # Only counters embedded in the alert itself are observed here. No flow-closure joins.
    flow = object_or_empty(data.get("flow"))
    applicable = event.kind in ("tcp", "udp")
    for name in ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient"):
        numeric(values, "alert_" + name, flow.get(name), 2**63 - 1, applicable=applicable, log=True)
    start = timestamp(flow.get("start"))
    valid_age = start is not None and start <= event.event_time
    values.update(alert_flow_age=log1p(event.event_time - start) if applicable and valid_age else 0.0,
                  alert_flow_age_missing=int(applicable and start is None),
                  alert_flow_age_invalid=int(applicable and start is not None and not valid_age),
                  alert_flow_age_not_applicable=int(not applicable))
    return values


def project(record):
    """Read only Wazuh alert envelopes, whether local Manager JSON or AIT-ADS JSONL."""
    try:
        payload = unwrap(record)
    except ValueError:
        return None, "invalid_record", None
    if not isinstance(payload.get("rule"), dict) or not payload.get("location"):
        return payload, "invalid_envelope", None
    data = object_or_empty(payload.get("data"))
    source = classify(payload, data)
    if source == "suricata_eve":
        parsed = parse_eve(payload)
        if parsed is None:
            return payload, "network_suricata", None
        return payload, "network_suricata", replace(parsed, route=NETWORK, context=network_context(parsed, data))
    if source != "native":
        return payload, source, None
    route, family = host_family(payload)
    return payload, family, native_event(payload, route) if route else None


def attach_history(event, state):
    def extra(values, short, long):
        values["burst_ratio_60_to_300"] = len(short.events) / len(long.events) if long.events else 0.0
        if event.route in (AUTH, PRIVILEGE):
            for secs, window in ((60, short), (300, long)):
                successes, failures = window.kinds["success"], window.kinds["failure"]
                values[f"prior_success_{secs}s"] = log1p(successes)
                values[f"prior_failure_{secs}s"] = log1p(failures)
                values[f"prior_failure_ratio_{secs}s"] = failures / (successes + failures) if successes + failures else 0
                values[f"prior_privileged_{secs}s"] = log1p(window.kinds["privileged_action"])
    return state.observe(event, extra)


def model_group(event):
    if event.route == NETWORK:
        return event.kind if (event.identity is not None and not event.context["dest_missing"]
                              and event.peer and event.kind in ("tcp", "udp", "icmp", "icmpv6")
                              and (event.kind not in ("tcp", "udp") or all(
                                  not event.context[f"{key}_{state}"] for key in ("src_port", "dest_port")
                                  for state in ("invalid", "missing", "not_applicable")))) else None
    return event.kind if event.kind != "other" else None


def contracts():
    base = {"timestamp": "2022-01-01T00:00:00Z", "agent": {"ip": "192.0.2.1"}, "rule": {"level": 5}}
    samples = (
        base | {"location": "/var/log/suricata/eve.json", "data": {
            "event_type": "alert", "timestamp": base["timestamp"], "src_ip": "192.0.2.2",
            "dest_ip": "192.0.2.3", "proto": "TCP", "src_port": 1234, "dest_port": 443,
            "alert": {"signature_id": 1}, "flow_id": 1}},
        base | {"location": "/var/log/auth.log", "full_log": "Jan 1 00:00:00 h sshd[1]: Accepted password for u from 192.0.2.2 port 1234"},
        base | {"location": "journald", "full_log": "sudo[1]: session opened for user u by (uid=0)"},
    )
    result = {}
    for item in samples:
        _, _, event = project(item)
        history, _ = attach_history(event, BehavioralHistory())
        result[event.route] = {"context": tuple(event.context), "context_history": tuple(history)}
    return result


ALERT_CONTRACTS = contracts()

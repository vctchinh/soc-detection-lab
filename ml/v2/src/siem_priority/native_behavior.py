"""Shared host-access alert projection for General Native fit, replay and shadow."""
from math import log1p
import re

from siem_ml.alerts import classify, object_or_empty, string, timestamp, unwrap

from .alert_behavior import PRIV_ACCOUNT, PRIV_PROGRAM, host_family
from .behavior import BehavioralHistory, Event, category, token
from .ssh import AUTH as SSH_AUTH, SESSION, account_name, parse_ssh, peer_address

NATIVE = "wazuh_native_general_experimental"
UNIFIED = "wazuh-general-native-shadow-1"
NATIVE_CLOCK = "manager_timestamp_or_ads_export_proxy"
CONTRACT_VERSION = "wazuh-native-host-access-1"
FAMILIES = ("ssh", "host_authentication", "host_session", "privileged")
OUTCOMES = ("success", "failure", "incomplete")
ACTIONS = ("opened", "closed")
METHODS = ("password", "publickey", "keyboard-interactive", "hostbased", "none", "pam", "other")
STATES = ("present", "missing", "invalid", "not_applicable")
PAM = re.compile(r"\bpam_[a-z0-9_]+\(([^:()]+):(auth|session|account)\):", re.IGNORECASE)
PAM_USER = re.compile(r"\buser=([^\s;()]+)")
PAM_REMOTE = re.compile(r"\brhost=([^\s;()]+)")
LOCAL_PAM = {"login", "systemd-user", "systemd", "gdm-password", "gdm-autologin", "lightdm", "polkit-1", "cron", "crond"}
HOST_SSH = {"sshd", "sshd-session", "sshd-auth"}
WINDOWS = (60, 300)
HISTORY_NAMES = ("prior_host_events", "prior_same_subtype", "prior_same_subtype_ratio",
                 "prior_subtype_diversity", "prior_account_diversity", "prior_auth_outcomes",
                 "prior_auth_failure_ratio", "prior_privileged_events")
HISTORY_COLUMNS = tuple(f"{name}_{size}s" for size in WINDOWS for name in HISTORY_NAMES) + (
    "has_prior", "gap_seconds",
)


def availability(raw, parsed, applicable=True):
    if not applicable:
        return "not_applicable"
    if parsed is not None:
        return "present"
    return "missing" if raw is None or raw == "" else "invalid"


def context(outcome, session, command, method, account_state, peer_state):
    values = {"privileged": 0, "privileged_command": int(command)}
    category(values, "outcome", outcome, OUTCOMES, applicable=session is None and not command)
    category(values, "session", session, ACTIONS, applicable=outcome is None and not command)
    category(values, "auth_method", method, METHODS, applicable=outcome is not None)
    for field, state in (("account", account_state), ("peer", peer_state)):
        values.update({f"{field}_{name}": int(state == name) for name in STATES})
    return values


CONTEXT_COLUMNS = tuple(context("success", None, False, "password", "present", "present"))
NATIVE_CONTRACTS = {NATIVE: {"context": CONTEXT_COLUMNS, "context_history": CONTEXT_COLUMNS + HISTORY_COLUMNS}}


def project_native(payload):
    """Project a canonical native payload. Return family, subtype, event and refusal reason."""
    if not isinstance(payload.get("rule"), dict) or not string(payload.get("location")):
        return "invalid_envelope", None, None, "invalid_wazuh_envelope"
    data = object_or_empty(payload.get("data"))
    decoder = object_or_empty(payload.get("decoder")).get("name")
    program = object_or_empty(payload.get("predecoder")).get("program_name")
    if isinstance(payload.get("syscheck"), dict) or decoder in ("syscheck", "ossec-syscheck"):
        return "file_integrity", None, None, "native_family_outside_host_access_contract"
    log = payload.get("full_log")
    log = log if isinstance(log, str) else ""
    body = log.casefold()
    pam = PAM.search(log)
    service = pam[1].casefold() if pam else None
    privilege = (decoder in ("sudo", "su") or program in ("sudo", "su")
                 or service in ("sudo", "sudo-i", "su", "su-l") or PRIV_PROGRAM.search(log) is not None)
    ssh = parse_ssh(payload)
    is_ssh = ssh is not None or service in HOST_SSH
    if not (is_ssh or privilege or service in LOCAL_PAM):
        _, family = host_family(payload)
        if service in ("dovecot", "imap", "pop3", "smtp"):
            family = "mail_host_alert"
        elif decoder in ("kernel", "auditd", "rootcheck"):
            family = "system_security"
        return family, None, None, "native_family_outside_host_access_contract"

    family = "ssh" if is_ssh else "privileged" if privilege else "host_authentication"
    outcome = ssh.outcome if ssh else None
    session = ssh.session_action if ssh else None
    method = ssh.method if ssh else None
    command = False
    if outcome is None and session is None:
        if pam and pam[2].casefold() == "auth" and "authentication failure" in body:
            outcome, method = "failure", "pam"
        elif (privilege or pam and pam[2].casefold() == "session") and (match := SESSION.search(body)):
            session = match["action"]
        elif privilege and "incorrect password" in body:
            outcome = "failure"
        elif privilege and ("command=" in body or string(data.get("command"))):
            command = True

    if session and family == "host_authentication":
        family = "host_session"
    subtype = outcome or (f"session_{session}" if session else "privileged_action" if command else "other")
    if subtype == "other":
        return family, subtype, None, "unrecognized_native_access_subtype"

    # Identifiers stay in causal state. Model inputs contain only their availability.
    ssh_auth = SSH_AUTH.match(ssh.message.body) if ssh and ssh.message else None
    actor = ssh_auth["account"] if ssh_auth else ssh.account if ssh else None
    account_match = SESSION.search(log) if session else PAM_USER.search(log) or PRIV_ACCOUNT.search(log)
    raw_account = actor or data.get("dstuser") or (account_match[1] if account_match else None) or data.get("srcuser")
    account = account_name(raw_account)
    remote = PAM_REMOTE.search(log) if outcome else None
    raw_peer = (ssh_auth["peer"] if ssh_auth else ssh.peer if ssh else None) or data.get("srcip") or (remote[1] if remote else None)
    peer = peer_address(raw_peer)
    values = context(outcome, session, command, "keyboard-interactive" if method == "keyboard-interactive/pam" else method,
                     availability(raw_account, account), availability(raw_peer, peer, is_ssh and outcome is not None or raw_peer is not None))
    values["privileged"] = int(privilege)

    at = timestamp(payload.get("timestamp"))
    origin = "wazuh.timestamp"
    if at is None:
        at, origin = timestamp(payload.get("@timestamp")), "ads.@timestamp"
    if at is None:
        return family, subtype, None, "missing_or_invalid_native_clock"

    agent = object_or_empty(payload.get("agent"))
    observer = string(agent.get("ip")) or string(agent.get("id"))
    alert_id = string(payload.get("id"))
    identity = (observer, alert_id) if observer and alert_id else None
    # BehavioralHistory keys on peer. For Host the key denotes the monitored host.
    event = Event(NATIVE, observer or "", "host", at, at, origin, observer, subtype,
                  token(account) if account else None, None, values, "wazuh", identity,
                  history_attribute=int(privilege))
    return family, subtype, event, None


def native_projection(record):
    """Select the native branch using the same envelope and source classifier as Network."""
    try:
        payload = unwrap(record)
    except ValueError:
        return None
    if classify(payload, object_or_empty(payload.get("data"))) != "native":
        return None
    return payload, project_native(payload)


def native_history(event, scopes, stats, max_scopes):
    if not event.observer:
        return event.context, "missing_entity"
    key = event.route, event.observer, event.scope
    state = scopes.pop(key, None)
    if state is None:
        if len(scopes) == max_scopes:
            scopes.popitem(last=False)
            stats["scope_evicted"] += 1
        state = BehavioralHistory()
    before = state.stats.copy()
    values, quality = state.observe(event, lambda values, short, long: history_features(event.kind, values, short, long))
    stats.update(state.stats - before)
    scopes[key] = state
    return values, quality


def history_features(kind, values, short, long):
    for size, window in zip(WINDOWS, (short, long)):
        count = len(window.events)
        same = window.kinds[kind]
        failures = window.kinds["failure"]
        outcomes = failures + window.kinds["success"]
        privileged = window.processes[1]
        features = (log1p(count), log1p(same), same / count if count else 0, log1p(len(window.kinds)),
                    values[f"prior_target_diversity_{size}s"], log1p(outcomes),
                    failures / outcomes if outcomes else 0, log1p(privileged))
        values.update({f"{name}_{size}s": value for name, value in zip(HISTORY_NAMES, features)})


def contract_document():
    return {
        "schema": CONTRACT_VERSION, "route": NATIVE, "observation": "Wazuh alerts only",
        "compatible_families": list(FAMILIES), "clock_policy": NATIVE_CLOCK,
        "context_columns": list(CONTEXT_COLUMNS), "history_columns": list(HISTORY_COLUMNS),
        "preprocessing": {"categories": "fixed one-hot", "counts_diversity_and_gap": "log1p",
                          "ratios": "unchanged", "gap_without_prior": 0, "has_prior_column": "has_prior"},
        "history": {"windows_seconds": list(WINDOWS), "order": "prior input rows only; equal times follow arrival order",
                    "key": "observer; account used for diversity only", "warm": "300 seconds observed without truncation or late invalidation",
                    "cold_start": "Context ignores history state. Context+History abstains while cold."},
        "inference_groups": "family/subtype must have support in both fit and calibration",
        "candidate_H1": "context", "candidate_H2": "context_history",
        "excluded_from_X": ["IP", "username", "host identifier", "rule ID", "rule level", "absolute timestamp",
                            "attack labels", "simulation identifiers", "collector representation"],
    }

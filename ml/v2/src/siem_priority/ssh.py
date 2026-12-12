"""Typed SSH authentication events from Wazuh native source messages."""
from dataclasses import dataclass
from ipaddress import ip_address
import re

from siem_ml.alerts import adapt, object_or_empty, timestamp, unwrap

SSH = r"sshd(?:-session|-auth)?"
PREFIX = re.compile(
    rf"(?:(?P<host>\S+)\s+)?(?P<program>{SSH})\[(?P<pid>\d+)\]:\s*(?P<body>.*)$"
)
AUTH = re.compile(
    r"^(?P<state>Accepted|Failed|Partial|Postponed) (?P<method>[a-zA-Z0-9_/-]+) for "
    r"(?:(?:invalid|illegal) user )?(?P<account>\S+) from (?P<peer>\S+) port (?P<port>\d+)(?:\s|$)"
)
SESSION = re.compile(r"\bsession (?P<action>opened|closed) for user (?P<account>[^\s(]+)")
TIMESTAMP_PREFIX = re.compile(
    r"^(?P<clock>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d)\s+"
)
METHODS = {"password", "publickey", "keyboard-interactive", "keyboard-interactive/pam", "hostbased", "none"}


@dataclass(frozen=True, slots=True)
class Message:
    host: str | None
    program: str
    pid: int
    body: str
    clock: str | None


def source_message(line):
    if not isinstance(line, str):
        return None
    prefix = TIMESTAMP_PREFIX.match(line)
    rest = line[prefix.end():] if prefix else line
    match = PREFIX.fullmatch(rest.strip())
    if match is None:
        return None
    return Message(match["host"], match["program"], int(match["pid"]), match["body"].strip(),
                   prefix["clock"] if prefix else None)


def peer_address(value):
    try:
        return str(ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def peer_port(value):
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 5:
        value = int(value)
    return value if type(value) is int and 1 <= value <= 65535 else None


def account_name(value):
    if isinstance(value, str) and value and len(value) <= 256 and not any(c.isspace() for c in value):
        return value
    return None


@dataclass(frozen=True, slots=True)
class SSHEvent:
    event_type: str
    outcome: str | None
    method: str | None
    peer: str | None
    account: str | None
    peer_port: int | None
    process_id: int | None
    session_action: str | None
    message: Message | None


def parse_ssh(row):
    data = object_or_empty(row.get("data"))
    pre = object_or_empty(row.get("predecoder"))
    decoder = object_or_empty(row.get("decoder"))
    message = source_message(row.get("full_log"))
    programs = ("sshd", "sshd-session", "sshd-auth")
    if message is None and pre.get("program_name") not in programs and decoder.get("name") not in programs:
        return None
    key_peer = peer_address(data.get("srcip"))
    key_account = account_name(data.get("dstuser")) or account_name(data.get("srcuser"))
    key_port = peer_port(data.get("srcport"))
    if message and (auth := AUTH.match(message.body)):
        outcome = {"Accepted": "success", "Failed": "failure"}.get(auth["state"], "incomplete")
        method = auth["method"] if auth["method"] in METHODS else "other"
        return SSHEvent(f"ssh_auth_{outcome}", outcome, method, peer_address(auth["peer"]),
                        account_name(auth["account"]), peer_port(auth["port"]), message.pid, None, message)
    if message and (session := SESSION.search(message.body)):
        return SSHEvent("ssh_session", None, None, key_peer, account_name(session["account"]),
                        key_port, message.pid, session["action"], message)
    return SSHEvent("ssh_other", None, None, key_peer, key_account, key_port,
                    message.pid if message else None, None, message)


@dataclass(frozen=True, slots=True)
class CanonicalSSH:
    observer: str
    alert_id: str
    dedup_key: tuple[str, str, str]
    available_at: float
    manager_time: float
    arrival_seq: int
    clock_origin: str
    event: SSHEvent


def adapt_ssh(record, *, partition, ordinal, available_at=None):
    row = unwrap(record)
    alert = adapt(record, domain="local", partition=partition, ordinal=ordinal)
    if alert.source != "native" or (event := parse_ssh(row)) is None:
        raise ValueError("out_of_scope")
    manager = object_or_empty(row.get("manager")).get("name")
    agent = object_or_empty(row.get("agent"))
    agent_id = agent.get("id")
    prefix = manager if isinstance(manager, str) else ""
    observer = f"{prefix}/{agent_id}" if isinstance(agent_id, str) and agent_id else alert.observer
    if available_at is None:
        at, origin = alert.available_at, "wazuh_timestamp_proxy"
    else:
        at, origin = timestamp(available_at), "ingest_timestamp"
        if at is None:
            raise ValueError("invalid_ingest_timestamp")
    key = (observer, str(alert.observed_at), alert.alert_id or alert.dedup_key.hex())
    return CanonicalSSH(observer, alert.alert_id, key, at, alert.available_at, ordinal, origin, event)

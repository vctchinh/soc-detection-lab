"""Isolated V2 Host semantics. One instance processes one acquisition in arrival order."""

from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
import re

from siem_ml.alerts import object_or_empty
from siem_priority.generalized import agent_key, alert_clock, host_family, source_fields
from siem_priority.ssh import AUTH, SESSION, account_name, peer_address, peer_port


WINDOWS = (60, 300)
HISTORY_TTL = WINDOWS[-1]
SESSION_TTL = 300
FILE_TTL = 1800
MAX_OBSERVERS = 64
MAX_KEYS = 512
MAX_EVENTS = 512
MAX_RECENT_IDS = 8192
FIM_STAGES = {"added": "create", "modified": "modify", "deleted": "delete"}
FIM_RULES = {"554": "create", "550": "modify", "553": "delete"}
SHA256 = re.compile(r"[0-9a-fA-F]{64}")
PERMISSION = re.compile(r"(?:[0-7]{3,4}|[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-])")
COMMAND = re.compile(r"\bCOMMAND=([^\r\n]+)", re.I)
PAM_STAGE = re.compile(r"\bsession (opened|closed)\b")
DENIAL = re.compile(r"password is required|not in sudoers|not allowed to execute|command not allowed", re.I)


def bounded_int(value, limit=2**64 - 1, minimum=0):
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        value = int(value)
    return value if type(value) is int and minimum <= value <= limit else None


def string(value):
    return value if isinstance(value, str) and value.strip() and len(value) <= 4096 and "\x00" not in value else None


def path_name(value):
    name = string(value)
    return name if name and name.startswith("/") else None


def regex_value(value, regex):
    return value.casefold() if isinstance(value, str) and regex.fullmatch(value) else None


def field_value(quality, name, raw, parser):
    value = parser(raw)
    quality[name] = "valid" if value is not None else "missing" if raw in (None, "") else "invalid"
    return value


def ssh_fields(row, event, quality):
    data = object_or_empty(row.get("data"))
    body = event.message.body if event.message else ""
    auth, lifecycle = AUTH.match(body), SESSION.search(body)
    raw = {
        "account": ((auth or lifecycle)["account"] if auth or lifecycle else None,
                    data.get("dstuser") or data.get("srcuser"), account_name),
        "source_ip": (auth["peer"] if auth else None, data.get("srcip"), peer_address),
        "source_port": (auth["port"] if auth else None, data.get("srcport"), peer_port),
    }
    values = {}
    for name, (message, structured, parser) in raw.items():
        a = field_value(quality, name + "_log", message, parser)
        b = field_value(quality, name + "_structured", structured, parser)
        if a is not None and b is not None and a != b:
            quality[name], values[name] = "conflict", None
        else:
            values[name] = a if a is not None else b
            quality[name] = "valid" if values[name] is not None else (
                "invalid" if "invalid" in (quality[name + "_log"], quality[name + "_structured"]) else "missing")
    values["ssh_pid"] = field_value(quality, "ssh_pid", event.process_id, lambda pid: bounded_int(pid, 2**32 - 1, 1))
    quality["authentication_method"] = "valid" if event.method else "missing" if auth else "not_applicable"
    quality["authentication_outcome"] = "valid" if event.outcome else "missing" if auth else "not_applicable"
    quality["pam_lifecycle"] = "valid" if event.session_action else "not_applicable"
    return values


def privilege_context(kind, decoder, program, body, data, quality):
    is_privilege = kind == "privileged" or program in ("sudo", "su") or decoder in ("sudo", "su")
    if not is_privilege:
        return None, None, None
    audit = object_or_empty(data.get("audit"))
    command = COMMAND.search(body)
    command_value = field_value(quality, "privilege_command", data.get("command") or audit.get("command") or (
        command[1].strip() if command else None), string)
    field_value(quality, "privilege_actor", data.get("srcuser"), account_name)
    field_value(quality, "privilege_target_account", data.get("dstuser"), account_name)
    if DENIAL.search(body):
        action = "permission_denied"
    elif action_match := PAM_STAGE.search(body):
        action = "session_" + action_match[1]
    elif re.search(r"\btype=EXECVE\b", body) and (decoder == "auditd" or audit):
        action = "execution_audit"
    else:
        action = "command_record" if command_value else "other"
    privilege_type = "sudo" if "sudo" in (decoder, program) or re.search(r"\bsudo(?:\[\d+\])?:", body) else "su"
    return privilege_type, action, int(command_value is not None)


def fim_fields(row, quality):
    raw = object_or_empty(row.get("syscheck"))
    data = {}
    fields = {
        "inode": lambda x: bounded_int(x, minimum=1),
        "uid": lambda x: bounded_int(x, 2**32 - 1),
        "gid": lambda x: bounded_int(x, 2**32 - 1),
        "permissions": lambda x: regex_value(x, PERMISSION),
        "sha256": lambda x: regex_value(x, SHA256),
        "size": bounded_int,
    }
    data["path"] = field_value(quality, "file_path", raw.get("path"), path_name)
    rule_stage = FIM_RULES.get(str(object_or_empty(row.get("rule")).get("id")))
    data["stage"] = field_value(quality, "structured_file_stage", raw.get("event"), lambda v: FIM_STAGES.get(string(v)))
    if data["stage"] and rule_stage and data["stage"] != rule_stage:
        data["stage"], quality["file_stage"] = None, "conflict"
    else:
        if data["stage"] is None and quality["structured_file_stage"] == "missing" and raw:
            data["stage"] = rule_stage
        quality["file_stage"] = "valid" if data["stage"] else quality["structured_file_stage"]
    for name, parser in fields.items():
        source = "perm" if name == "permissions" else name
        for side in ("before", "after"):
            key = f"{name}_{side}"
            data[key] = field_value(quality, key, raw.get(f"{source}_{side}"), parser)
    return data


@dataclass(slots=True)
class Session:
    at: float
    account: str
    peer: str
    port: int
    opened: bool = False


@dataclass(slots=True)
class FileVersion:
    at: float
    stage: str
    inode: int | None
    created_seen: bool
    metadata: dict


@dataclass(slots=True)
class Observer:
    start: float
    watermark: float
    sessions: OrderedDict = field(default_factory=OrderedDict)
    paths: OrderedDict = field(default_factory=OrderedDict)
    peers: OrderedDict = field(default_factory=OrderedDict)
    accounts: OrderedDict = field(default_factory=OrderedDict)
    file_events: OrderedDict = field(default_factory=OrderedDict)
    recent_ids: OrderedDict = field(default_factory=OrderedDict)


@dataclass(slots=True)
class Observation:
    family: str
    status: str
    features: dict
    quality: dict
    ssh_link: str | None = None
    fim_link: str | None = None


def put(table, key, item, limit, stats, name):
    table.pop(key, None)
    if len(table) == limit:
        table.popitem(last=False)
        stats[name + "_capacity_evictions"] += 1
    table[key] = item


def recent(table, key, now, stats, name):
    if key is None:
        return None
    bounded = table.get(key)
    if bounded is None:
        return None
    while bounded and bounded[0][0] <= now - HISTORY_TTL:
        bounded.popleft()
        stats[name + "_expired_records"] += 1
    return bounded


def add_history(table, key, now, value, stats, name):
    entries = recent(table, key, now, stats, name)
    if entries is None:
        entries = deque()
    if len(entries) == MAX_EVENTS:
        entries.popleft()
        stats[name + "_event_evictions"] += 1
    entries.append((now, value))
    put(table, key, entries, MAX_KEYS, stats, name)


def add_auth_features(result, name, key, table, now, stats):
    prior = recent(table, key, now, stats, name) or ()
    for sec in WINDOWS:
        event_window = [v for at, v in prior if now - at < sec]
        count = len(event_window)
        failure = sum(outcome == "failure" for outcome, _ in event_window)
        result[f"{name}_attempt_count_{sec}s"] = count if key is not None else None
        result[f"{name}_failure_ratio_{sec}s"] = failure / count if count else None
        other = "account" if name == "peer" else "peer"
        result[f"{name}_{other}_diversity_{sec}s"] = (
            len({value for _, value in event_window if value is not None}) if key is not None else None)


def compatible_session(saved, current):
    checks = (("account", "account"), ("source_ip", "peer"), ("source_port", "port"))
    return (current["account"] == saved.account and all(
        current[a] is None or current[a] == getattr(saved, b) for a, b in checks))


def ssh_context(row, event, state, now, features, quality, stats):
    values = ssh_fields(row, event, quality)
    actor, peer, port, pid = (values[name] for name in ("account", "source_ip", "source_port", "ssh_pid"))
    features.update(authentication_event=event.outcome, authentication_method=event.method,
                    pam_lifecycle=event.session_action)
    link, saved = None, None
    if event.session_action:
        if any(quality[name] == "conflict" for name in ("account", "source_ip", "source_port")):
            link = "conflict"
        elif pid is None or actor is None:
            link = "missing_key"
        elif not (saved := state.sessions.get(pid)):
            link = "no_prior_anchor"
        elif now - saved.at > SESSION_TTL:
            link = "expired"
        elif not compatible_session(saved, values):
            link = "conflict"
        else:
            link = "linked"
            peer = peer or saved.peer
    features["ssh_prior_authenticated_session"] = int(link == "linked") if link else None
    features["ssh_prior_pam_open_seen"] = int(saved.opened) if link == "linked" else None
    features["ssh_session_age_seconds"] = now - saved.at if link == "linked" else None
    add_auth_features(features, "peer", peer, state.peers, now, stats)
    add_auth_features(features, "account", actor, state.accounts, now, stats)

    if event.outcome in ("success", "failure"):
        if peer:
            add_history(state.peers, peer, now, (event.outcome, actor), stats, "peer")
        if actor:
            add_history(state.accounts, actor, now, (event.outcome, peer), stats, "account")
    if event.outcome == "success" and pid is not None:
        state.sessions.pop(pid, None)
        if actor and peer and port is not None:
            put(state.sessions, pid, Session(now, actor, peer, port), MAX_KEYS, stats, "ssh_session")
    elif event.outcome in ("failure", "incomplete") and (anchor := state.sessions.get(pid)):
        if not compatible_session(anchor, values):
            del state.sessions[pid]
    elif link == "linked":
        if event.session_action == "opened":
            saved.opened = True
        elif event.session_action == "closed":
            del state.sessions[pid]
    return link


def fim_context(data, state, now, features, stats):
    path, stage = data["path"], data["stage"]
    # Wazuh can place the last observed file metadata in *_after on delete.
    # Such a snapshot is evidence about the deleted file, never state for a later generation.
    inode = data["inode_before"] if stage == "delete" and data["inode_before"] is not None else data["inode_after"]
    old = state.paths.get(path) if path else None
    inode_changed = (data["inode_before"] != data["inode_after"]) if (
        stage == "modify" and data["inode_before"] is not None and data["inode_after"] is not None) else None
    if path is None or stage is None:
        link = "missing_key"
    elif stage == "create":
        link = "new_generation"
    elif inode_changed:
        link = "inode_conflict"
    elif old is None or now - old.at > FILE_TTL:
        link = "no_prior_live_path"
    elif old.inode is not None and inode is not None:
        link = "path_inode" if old.inode == inode else "inode_conflict"
    else:
        link = "path_only"
    live = link in ("path_inode", "path_only")

    features.update(fim_stage=stage, fim_prior_stage=old.stage if live else None,
                    fim_prior_create_seen=int(old.created_seen) if live else None,
                    fim_seconds_since_prior=now - old.at if live else None, fim_inode_changed=inode_changed)
    for sec in WINDOWS:
        window = recent(state.file_events, path, now, stats, "fim_history") or ()
        features[f"fim_prior_path_event_count_{sec}s"] = sum(now - at < sec for at, _ in window) if path else None
    for name in ("uid", "gid", "permissions", "sha256", "size"):
        before, after = data[f"{name}_before"], data[f"{name}_after"]
        if stage == "modify" and before is None and link == "path_inode":
            before = old.metadata[name]
        features[f"fim_{name}_changed"] = int(before != after) if stage == "modify" and before is not None and after is not None else None
    before_digest = data["sha256_before"]
    prior_digest = old.metadata["sha256"] if live else None
    features["fim_digest_continues_prev"] = int(before_digest == prior_digest) if (
        stage == "modify" and link == "path_inode" and before_digest and prior_digest) else None
    if path and stage:
        add_history(state.file_events, path, now, stage, stats, "fim_history")
        if stage == "delete":
            state.paths.pop(path, None)
        else:
            put(state.paths, path, FileVersion(now, stage, inode, stage == "create" or bool(live and old.created_seen),
                {name: data[f"{name}_after"] for name in ("uid", "gid", "permissions", "sha256", "size")}),
                MAX_KEYS, stats, "fim_path")
    return link


class HostSemanticPrototype:
    """Bounded in-memory state; create a new instance at acquisition/reset boundaries."""

    def __init__(self):
        self.observers = OrderedDict()
        self.stats = Counter()

    def observe(self, row):
        decoder, program, groups = source_fields(row)
        body = row.get("full_log") or ""
        body = body if isinstance(body, str) else ""
        family, kind, ssh = host_family(row, decoder, program, groups, body)
        observer, now = agent_key(row), alert_clock(row)
        selected = family in ("host_access", "file_integrity")
        if not observer or observer.startswith("/") or not isinstance(now, (int, float)) or not float("-inf") < now < float("inf"):
            return Observation(family, "missing_observer_or_time", {}, {}) if selected else None
        state = self.observers.get(observer)
        status = "late" if state and now < state.watermark else "ok"
        raw_id = row.get("id")
        identity = (raw_id, now) if isinstance(raw_id, str) and raw_id else None
        if state and identity in state.recent_ids:
            status = "duplicate"
        if status == "ok":
            if state is None:
                state = Observer(now, now)
            put(self.observers, observer, state, MAX_OBSERVERS, self.stats, "observer")
            state.watermark = now
            if identity:
                put(state.recent_ids, identity, None, MAX_RECENT_IDS, self.stats, "recent_id")
        if not selected:
            return None
        self.stats[status] += 1
        features, quality = {}, {}
        ssh_link, fim_link = None, None
        if family == "host_access":
            priv, action, command = privilege_context(kind, decoder, program, body, object_or_empty(row.get("data")), quality)
            if priv and "successful" in str(object_or_empty(row.get("rule")).get("description", "")).lower():
                quality["privilege_success_description"] = "conflict" if action == "permission_denied" else "unverified"
            features.update(privilege_context=priv, privilege_action=action, privilege_command_present=command)
            if ssh and status == "ok":
                ssh_link = ssh_context(row, ssh, state, now, features, quality, self.stats)
            elif ssh:
                ssh_fields(row, ssh, quality)
                features.update(authentication_event=ssh.outcome, authentication_method=ssh.method,
                                pam_lifecycle=ssh.session_action)
                for name, other in (("peer", "account"), ("account", "peer")):
                    for sec in WINDOWS:
                        for column in (f"{name}_attempt_count_{sec}s", f"{name}_failure_ratio_{sec}s",
                                       f"{name}_{other}_diversity_{sec}s"):
                            features[column] = None
                for column in ("ssh_prior_authenticated_session", "ssh_prior_pam_open_seen", "ssh_session_age_seconds"):
                    features[column] = None
                ssh_link = status if ssh.session_action else None
        else:
            data = fim_fields(row, quality)
            if status == "ok":
                fim_link = fim_context(data, state, now, features, self.stats)
            else:
                features = dict.fromkeys(("fim_prior_stage", "fim_prior_create_seen", "fim_seconds_since_prior",
                    "fim_prior_path_event_count_60s", "fim_prior_path_event_count_300s", "fim_uid_changed",
                    "fim_gid_changed", "fim_permissions_changed", "fim_sha256_changed", "fim_size_changed", "fim_inode_changed",
                    "fim_digest_continues_prev"))
                features["fim_stage"] = data["stage"]
                fim_link = status
        return Observation(family, status, features, quality, ssh_link, fim_link)

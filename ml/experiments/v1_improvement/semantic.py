"""Versioned alert semantics derived from the Manager record and causal state."""
from collections import Counter, OrderedDict, deque
from hashlib import blake2b, sha256
import json
from pathlib import Path
import re

import numpy as np

from siem_ml.alerts import classify, object_or_empty, original_clock, timestamp
from siem_ml.common import digest_file, read_json, write_json
from siem_ml.features import Contract, FIELDS, group, number

VERSION = "ait-base-v1-semantics-002"
METHODS = ("get", "post", "head", "put", "delete", "patch", "connect", "options", "trace", "other")
TRANSPORT = ("tcp", "udp", "icmp", "ipv6-icmp", "sctp")
APPLICATION = ("http", "http2", "tls", "dns", "ssh", "smtp", "imap", "ftp", "smb", "quic")
HTTP_LINE = re.compile(r'^[^"]*"([A-Z]{2,12}) (\S+) HTTP/[^"]+" (\d{3}) (\d+|-)(?: "[^"]*" "([^"]*)")?')
SERVICE = re.compile(r"\b(sshd|sudo|su|dovecot|auditd)\b(?:\[\d+\])?:", re.I)
ACCOUNT = re.compile(r"\b(?:user=<([^>]+)>|(?:for (?:invalid user )?|user=)([^\s;<>]+))", re.I)
PATH_SCHEME = re.compile(r"^https?://[^/]+", re.I)
HEX = re.compile(r"[0-9a-f]{5,}", re.I)
EXTENSIONS = ({"html", "htm", "txt", "xml", "json", "csv", "pdf"}, {"php", "asp", "aspx", "cgi", "jsp", "js"},
              {"png", "jpg", "jpeg", "gif", "svg", "ico", "css"}, {"gz", "zip", "tar", "deb", "rpm"})

# Numeric ranges are bounded before projection. Category codes map to a fixed,
# human-readable vocabulary, with code zero reserved for missing.
CAT = {
    "sem_http_method": METHODS, "sem_http_status": ("1xx", "2xx", "3xx", "4xx", "5xx"),
    "sem_uri_extension": ("none", "document", "script", "static", "archive", "other"),
    "sem_uri_tail": ("root", "numeric", "hex", "alpha", "mixed"),
    "sem_user_agent": ("browser", "generic_client", "other"),
    "sem_auth_service": ("remote_login", "mail_login", "identity_switch", "elevation", "pam"),
    "sem_auth_event": ("success", "failure", "session_open", "session_close", "handshake"),
    "sem_priv_context": ("elevation", "identity_switch", "audit"),
    "sem_priv_event": ("command_record", "permission_denied", "session_open", "session_close", "authentication", "execution_audit"),
    "sem_transport": TRANSPORT, "sem_application": APPLICATION,
    "sem_dst_port": ("zero", "well_known", "registered", "dynamic"),
    "sem_direction": ("to_server", "to_client"), "sem_decoder": ("http", "auth", "privilege", "audit", "network", "other"),
    "sem_rule_family": ("auth", "web", "system", "network", "audit", "other"),
}
MAP = {k: {v: n for n, v in enumerate(values, 1)} for k, values in CAT.items()}
STATIC = (
    "sem_http_method", "sem_http_status", "sem_uri_extension", "sem_uri_tail", "sem_user_agent",
    "sem_uri_depth", "sem_uri_length", "sem_uri_query", "sem_uri_segments_numeric", "sem_response_bytes",
    "sem_auth_service", "sem_auth_event", "sem_priv_context", "sem_priv_event", "sem_command_present",
    "sem_transport", "sem_application", "sem_dst_port", "sem_network_tuple", "sem_direction", "sem_dns",
    "sem_decoder", "sem_rule_family", "sem_rule_severity", "sem_sensor_severity",
)
HISTORY = (
    "sem_history_rows", "sem_history_gap", "sem_history_uri_count", "sem_history_uri_diversity",
    "sem_history_auth_failures", "sem_history_auth_successes", "sem_history_failure_ratio",
    "sem_history_account_diversity", "sem_history_endpoint_diversity", "sem_history_port_diversity",
)
IDENTIFIERS = ("rule_id", "signature_id")
RISK = ("sem_user_agent", "sem_decoder", "sem_rule_family", "sem_rule_severity", "sem_sensor_severity")
COLUMNS = STATIC + HISTORY
DTYPE = np.dtype([(k, "<i2" if k in CAT else "<f4") for k in COLUMNS])
HISTORY_LIMITS = {"window_seconds": 60, "max_observers": 256, "max_events_per_observer": 2048}
DEFINITIONS = (
    "Allowlisted HTTP method", "HTTP status hundred range", "Allowlisted extension family", "Shape of final path segment",
    "Broad browser, generic client or other", "Number of path segments", "Length of path without query or authority",
    "Presence of query delimiter", "Number of numeric path segments", "Bounded logged response bytes",
    "Coarse SSH, mail, PAM or privilege service context", "Authentication outcome or lifecycle stage",
    "Observed sudo, su or audit context", "Command record, denial, authentication, execution audit or session stage",
    "Presence of a structured command field or command marker", "Allowlisted transport", "Allowlisted application protocol",
    "Destination port range", "Presence of EVE endpoint pair, ports and protocol", "Explicit direction supplied by sensor",
    "Structured DNS presence", "Coarse decoder family", "Coarse allowlisted Wazuh rule family",
    "Bounded Wazuh severity", "Bounded Suricata severity", "Prior alert count", "Seconds since last alert",
    "Prior URI-bearing alert count", "Distinct prior paths", "Prior authentication failures",
    "Prior authentication successes", "Prior failures divided by prior failures and successes",
    "Distinct prior accounts", "Distinct prior directed endpoint pairs", "Distinct prior destination ports",
)
for name, definition in zip(COLUMNS, DEFINITIONS, strict=True):
    FIELDS[name] = (None, {"dtype": "category" if name in CAT else "float", "unit": "enum" if name in CAT else "scalar",
                           "definition": definition, "sources": "native + suricata_eve when present",
                           "missing": "explicit category" if name in CAT else "minus one",
                           "availability": "strict prior arrival" if name in HISTORY else "observed current record",
                           "version": 2})


def contract(variant, original):
    variants = {"A": original.columns,
                "B": STATIC + IDENTIFIERS, "C": COLUMNS + IDENTIFIERS,
                "D": tuple(k for k in COLUMNS if k not in RISK)}
    cols = variants[variant]
    return original if variant == "A" else Contract(variant, VERSION, cols, {k: FIELDS[k][1] for k in cols})


def nonempty(*values):
    return next((x for x in values if isinstance(x, str) and x and x != "-"), "")


def as_port(value):
    n = number(value, 65535)
    return "" if n < 0 else "zero" if n == 0 else "well_known" if n < 1024 else "registered" if n < 49152 else "dynamic"


def http_fields(record, data, source, body, decoder):
    h = object_or_empty(data.get("http"))
    is_native_web = source == "native" and ("accesslog" in decoder or ("url" in data and "srcip" in data))
    parsed = HTTP_LINE.match(body[:4096]) if is_native_web else None
    if not (h or is_native_web):
        return ("", "", "", "", "", -1, -1, -1, -1, -1), ""
    method = nonempty(h.get("http_method"), data.get("method") if is_native_web else "",
                      data.get("protocol") if is_native_web else "", parsed[1] if parsed else "").lower()
    method = method if method in METHODS else "other" if method else ""
    status = number(h.get("status", data.get("id") if is_native_web else None), 599)
    if status < 100 and parsed:
        status = int(parsed[3])
    uri = nonempty(h.get("url"), data.get("url") if is_native_web else "", parsed[2] if parsed else "")
    if "::request_uri_not_seen" in uri:
        uri = ""
    ua = nonempty(h.get("http_user_agent"), h.get("user_agent"), data.get("user_agent") if is_native_web else "",
                  parsed[5] if parsed else "").lower()
    family = ("" if not ua else "browser" if ua.startswith(("mozilla/", "opera/")) else
              "generic_client" if ua.startswith(("curl/", "python-", "wget/", "go-http-client/")) else "other")
    length = number(h.get("length", parsed[4] if parsed else None), 2**31 - 1)
    h_status = f"{status // 100}xx" if 100 <= status <= 599 else ""
    if not uri:
        return (method, h_status, "", "", family, -1, -1, -1, -1, length), ""
    path = PATH_SCHEME.sub("", uri[:2048].partition("?")[0].partition("#")[0])
    segments = [segment for segment in path.split("/") if segment]
    tail = segments[-1] if segments else ""
    stem, dot, ext = tail.rpartition(".")
    shape_value = stem if dot else tail
    ext_family = ("none", "document", "script", "static", "archive")[
        next((i for i, group_ in enumerate(EXTENSIONS, 1) if ext.lower() in group_), 0)
    ] if not dot or any(ext.lower() in s for s in EXTENSIONS) else "other"
    shape = ("root" if not tail else "numeric" if shape_value.isdecimal() else "hex"
             if HEX.fullmatch(shape_value) else "alpha" if shape_value.isalpha() else "mixed")
    return ((method, h_status, ext_family, shape, family, len(segments), len(path), int("?" in uri),
             sum(s.isdecimal() for s in segments), length), path or "/")


def auth_fields(record, body, decoder, data):
    m = SERVICE.search(body[:240])
    program = m[1].lower() if m else decoder
    lower = body[:2048].lower()
    if program.startswith("sshd"):
        service = "remote_login"
    elif program.startswith("dovecot"):
        service = "mail_login"
    elif program == "su" or program.startswith("su-"):
        service = "identity_switch"
    elif program.startswith("sudo"):
        service = "elevation"
    else:
        service = "pam" if "pam_unix(" in lower else ""
    outcome = ""
    if service:
        if "session opened" in lower:
            outcome = "session_open"
        elif "session closed" in lower:
            outcome = "session_close"
        elif any(t in lower for t in ("authentication failure", "failed password", "failed publickey",
                                       "login failed", "auth failed", "invalid credentials",
                                       "maximum authentication attempts", "too many authentication failures",
                                       "user unknown", "invalid user")):
            outcome = "failure"
        elif any(t in lower for t in ("accepted password", "accepted publickey", "accepted keyboard",
                                       "imap-login: login:", "pop3-login: login:", "successful authentication")):
            outcome = "success"
        elif any(t in lower for t in ("did not receive identification", "invalid protocol identifier",
                                       "bad protocol version identification", "connection closed by authenticating")):
            outcome = "handshake"
    audit = object_or_empty(data.get("audit"))
    privilege = ("elevation" if service == "elevation" else "identity_switch" if service == "identity_switch"
                 else "audit" if audit or "audit" in decoder else "")
    command = bool(nonempty(data.get("command"), audit.get("command"), audit.get("exe")) or "command=" in lower)
    event = ""
    if privilege:
        if any(t in lower for t in ("not in sudoers", "command not allowed", "password is required", "not allowed to execute")):
            event = "permission_denied"
        elif outcome in {"session_open", "session_close"}:
            event = outcome
        elif privilege == "audit" and (command or "type=execve" in lower):
            event = "execution_audit"
        elif command:
            event = "command_record"
        elif outcome:
            event = "authentication"
    account = nonempty(data.get("srcuser"), data.get("dstuser"), data.get("user")) if service else ""
    if not account and service and (found := ACCOUNT.search(body[:1024])):
        account = nonempty(*found.groups())
    return (service, outcome, privilege, event, int(command) if privilege else -1), account


class History:
    def __init__(self):
        self.observers = OrderedDict()
        self.stats = Counter()

    def update(self, observer, at, path, outcome, account, endpoints, port):
        if not observer or at is None:
            return (-1,) * len(HISTORY)
        state = self.observers.get(observer)
        if state is not None and at < state[0][-1][0]:
            self.stats["late"] += 1
            return (-1,) * len(HISTORY)
        if state is None:
            if len(self.observers) == HISTORY_LIMITS["max_observers"]:
                self.observers.popitem(last=False)
                self.stats["observer_evictions"] += 1
            state = (deque(), [Counter() for _ in range(5)])
            self.observers[observer] = state
        self.observers.move_to_end(observer)
        queue, counters = state

        def remove():
            _, items = queue.popleft()
            for count, value in zip(counters, items, strict=True):
                if value:
                    count[value] -= 1
                    if not count[value]:
                        del count[value]

        while queue and at - queue[0][0] > HISTORY_LIMITS["window_seconds"]:
            remove()
        paths, auth, accounts, pairs, ports = counters
        failures, successes = auth["failure"], auth["success"]
        values = (len(queue), at - queue[-1][0] if queue else -1, paths.total(), len(paths), failures, successes,
                  failures / (failures + successes) if failures or successes else -1,
                  len(accounts), len(pairs), len(ports))
        if len(queue) == HISTORY_LIMITS["max_events_per_observer"]:
            remove()
            self.stats["event_evictions"] += 1
        items = (path, outcome, account, endpoints, port)
        queue.append((at, items))
        for count, value in zip(counters, items, strict=True):
            if value:
                count[value] += 1
        return values


def project(record, source, at, history):
    d = object_or_empty(record.get("data"))
    rule = object_or_empty(record.get("rule"))
    body = nonempty(record.get("full_log"))
    decoder = nonempty(object_or_empty(record.get("decoder")).get("name")).lower()
    web, path = http_fields(record, d, source, body, decoder)
    auth, account = auth_fields(record, body, decoder, d) if source == "native" else (("", "", "", "", -1), "")
    signature = object_or_empty(d.get("alert")) if source == "suricata_eve" else {}
    proto = nonempty(d.get("proto")).lower()
    app = nonempty(d.get("app_proto")).lower()
    if not app:
        app = "http" if web[0] else "ssh" if auth[0] == "remote_login" else ""
    sp, dp = number(d.get("src_port"), 65535), number(d.get("dest_port"), 65535)
    ips = (nonempty(d.get("src_ip"), d.get("srcip")), nonempty(d.get("dest_ip"), d.get("dstip")))
    direction = nonempty(d.get("direction"), signature.get("direction")).lower().replace("-", "_")
    family = ("network" if source == "suricata_eve" else "http" if web[0] or "accesslog" in decoder else
              "privilege" if auth[2] else "auth" if auth[0] else "audit" if "audit" in decoder else
              "other" if decoder else "")
    values = (*web, *auth, proto, app, as_port(dp),
              int(all(ips) and sp >= 0 and dp >= 0 and bool(proto)) if source == "suricata_eve" else -1,
              direction, int("dns" in d or app == "dns"), family, group(rule), number(rule.get("level"), 16),
              number(signature.get("severity"), 255))
    agent = object_or_empty(record.get("agent"))
    observer = nonempty(agent.get("ip"), agent.get("id"))
    prior = history.update(observer, at, path, auth[1], account, ips if all(ips) else (), dp + 1)
    return tuple(MAP[k].get(v, 0) if k in CAT else v for k, v in zip(COLUMNS, values + prior, strict=True))


def text_columns(rows, names):
    return {k: np.asarray(("<missing>", *CAT[k]), dtype=object)[rows[k]] if k in CAT else rows[k] for k in names}


def build_scenario(cache, scenario, public, out):
    ref = cache.rows(scenario)
    metadata = cache.info["dataset"]["files"][f"ait_ads/{scenario}_wazuh.json"]
    rows = np.lib.format.open_memmap(out / f"{scenario}.tmp", mode="w+", dtype=DTYPE, shape=(len(ref),))
    raw_file = public / f"ait_ads/{scenario}_wazuh.json"
    history = History()
    checksum = sha256()
    pos = 0
    availability = {}
    ready = cache.vocab["source"][ref["source"]]
    with raw_file.open("rb") as stream:
        for ordinal, line in enumerate(stream, 1):
            checksum.update(line)
            if pos == len(ref) or ordinal != ref["ordinal"][pos]:
                continue
            record = json.loads(line)
            d = object_or_empty(record.get("data"))
            source = classify(record, d)
            if source != ready[pos]:
                raise ValueError(f"Canonical identity mismatch for {scenario} ordinal {ordinal}")
            at = original_clock(record, d)[0]
            if at is None:
                raise ValueError(f"Invalid AIT clock at {scenario} ordinal {ordinal}")
            rows[pos] = project(record, source, at, history)
            pos += 1
    if checksum.hexdigest() != metadata["sha256"] or ordinal != metadata["rows"] or pos != len(ref):
        raise ValueError(f"Pinned source or canonical alignment mismatch for {scenario}")
    for source in set(ready):
        keep = ready == source
        availability[str(source)] = {"rows": int(keep.sum()), "features": {
            k: int(np.count_nonzero(keep & (rows[k] != (0 if k in CAT else -1)))) for k in COLUMNS}}
    rows.flush()
    del rows
    path = out / f"{scenario}.npy"
    (out / f"{scenario}.tmp").replace(path)
    write_json(out / f"{scenario}.json", {"scenario": scenario, "rows": pos, "sources": availability,
              "history": dict(history.stats), "sha256": digest_file(path), "raw_sha256": checksum.hexdigest(),
              "code_sha256": digest_file(Path(__file__))})
    print(f"Semantic cache {scenario}: {pos:,} canonical alerts", flush=True)


def semantic_rows(directory, scenario, *, verify=True):
    path = directory / f"{scenario}.npy"
    receipt = read_json(directory / f"{scenario}.json")
    if verify and (receipt["sha256"] != digest_file(path) or receipt["code_sha256"] != digest_file(Path(__file__))):
        raise ValueError(f"Semantic cache integrity mismatch for {scenario}")
    rows = np.load(path, mmap_mode="r", allow_pickle=False)
    if rows.dtype != DTYPE or len(rows) != receipt["rows"]:
        raise ValueError(f"Semantic dimensions mismatch for {scenario}")
    return rows

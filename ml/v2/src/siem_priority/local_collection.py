"""Read-only Docker Wazuh collection and checksummed SSH intake. Python 3.11+, stdlib only."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

VERSION = "wazuh-local-collector-1"
SCHEMA = "wazuh-local-acquisition-1"
DEFAULT_SOURCE = "/var/ossec/logs/alerts/alerts.json"
ROLES = {"routine-reference-candidate", "security-testing", "evaluation", "unknown"}
SPLITS = {"fit", "calibration", "evaluation", "unassigned"}
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
SOURCE_ID = re.compile(r"\d+:\d+:\d+\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
ORIGIN = re.compile(r"[0-9a-f]{64}\Z")
MAX_READ = 4 * 1024 * 1024
MAX_LINE = 1024 * 1024
MAX_HEADER = 16 * 1024 * 1024
ANCHOR = 256
SSH_PEER = re.compile(r"(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9.-]*\Z")

# Linux container commands. Open the inode once, then stat and read that descriptor.
# No TTY and no shell on Windows. Docker arguments reach this script as positional values.
READ_SCRIPT = r"""
set -eu
export LC_ALL=C
source=$1
previous=$2
offset=$3
anchor=$4
limit=$5
start_mode=$6
exec 3< "$source"
active_meta=$(stat -Lc '%d:%i:%W %s' /proc/self/fd/3)
active=${active_meta%% *}
size=${active_meta#* }
inode=$active
mode=active
if [ -n "$previous" ] && [ "$previous" != "$active" ]; then
    old_number=${previous#*:}
    old_number=${old_number%%:*}
    old=$(find "$(dirname "$source")" -xdev -type f -inum "$old_number" -print -quit 2>/dev/null || true)
    if [ -n "$old" ] && [ -r "$old" ]; then
        exec 4< "$old"
        old_meta=$(stat -Lc '%d:%i:%W %s' /proc/self/fd/4)
        if [ "${old_meta%% *}" = "$previous" ]; then
            exec 3<&4
            inode=$previous
            size=${old_meta#* }
            mode=old
        else
            mode=lost
        fi
    else
        mode=lost
    fi
fi
start=0
if [ "$mode" = lost ]; then
    anchor=0
elif [ -z "$previous" ] && [ "$start_mode" = end ]; then
    start=$size
    if [ "$start" -gt "$limit" ]; then start=$((start-limit)); else start=0; fi
elif [ "$offset" -le "$size" ]; then
    start=$((offset-anchor))
fi
count=$((size-start))
if [ "$count" -gt "$((limit+anchor))" ]; then count=$((limit+anchor)); fi
printf '%s %s %s %s %s %s\n' "$mode" "$inode" "$active" "$size" "$start" "$count"
if [ "$count" -gt 0 ]; then
    tail -c "+$((start+1))" <&3 | head -c "$count"
fi
"""


def now():
    return datetime.now(timezone.utc).isoformat()


def clock(text):
    value = datetime.fromisoformat(text) if isinstance(text, str) else None
    if value is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a UTC offset")
    return value.astimezone(timezone.utc)


def json_bytes(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def invalid_constant(token):
    raise ValueError(f"non-JSON constant: {token}")


def decode(raw):
    return json.loads(raw.decode("utf-8"), parse_constant=invalid_constant)


def checksum(data):
    return sha256(data).hexdigest()


def file_sha(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def alert(raw):
    if not raw.endswith(b"\n") or len(raw) > MAX_LINE:
        raise ValueError("not one complete, bounded NDJSON line")
    document = decode(raw)
    if (not isinstance(document, dict) or not isinstance(document.get("rule"), dict)
            or not isinstance(document.get("location"), str) or not document["location"]):
        raise ValueError("not a Wazuh Manager alert envelope")
    observed = clock(document.get("timestamp"))
    return document, observed


def object_value(value):
    return value if isinstance(value, dict) else {}


def alert_identity(document, observed):
    """Repository Wazuh identity semantics plus a separate canonical payload digest."""
    payload = checksum(json_bytes(document))
    ref = document.get("id")
    if not isinstance(ref, str) or not ref:
        return payload, payload
    manager = object_value(document.get("manager")).get("name")
    agent = object_value(document.get("agent"))
    identity = (manager, agent.get("id") or agent.get("ip"), ref, observed.isoformat())
    return checksum(json_bytes(identity)), payload


def name_token(name):
    if not isinstance(name, str) or ID.fullmatch(name) is None:
        raise ValueError("invalid acquisition ID")
    return name


def domain_path(value):
    if (not isinstance(value, str) or not value.startswith("/") or ".." in PurePosixPath(value).parts
            or any(c in value for c in ("\x00", "\r", "\n"))):
        raise ValueError("expected an absolute Linux source or receiver path")
    return value


def declaration(value):
    required = ("manager_version", "agent_version", "suricata_version", "ruleset_identity",
                "fim_configuration_identity", "scenario", "independence_group")
    if not isinstance(value, dict) or any(not isinstance(value.get(k), str) or not value[k].strip() for k in required):
        raise ValueError("acquisition declaration requires versions, identities, independence group and scenario")
    role, split = value.get("role"), value.get("intended_split")
    if role not in ROLES or split not in SPLITS:
        raise ValueError("invalid role or split")
    if (role != "routine-reference-candidate" and split in ("fit", "calibration")
            or role == "routine-reference-candidate" and split == "evaluation"):
        raise ValueError("role and intended split conflict")
    name_token(value["independence_group"])
    return {key: value[key] for key in (*required, "role", "intended_split")}


@dataclass(frozen=True)
class Read:
    mode: str
    inode: str
    active_inode: str
    size: int
    start: int
    payload: bytes
    origin: str


class SourceUnavailable(RuntimeError):
    pass


class DockerSource:
    def __init__(self, container, source, command=("docker",)):
        self.container = name_token(container)
        self.source = domain_path(source)
        self.command = list(command)

    def call(self, args):
        try:
            return subprocess.run([*self.command, *args], check=True, capture_output=True, timeout=15).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            raise SourceUnavailable("Docker inspect or read failed; cursor retained") from exc

    def read(self, cursor, start_mode, limit):
        response = self.call(["inspect", "--type", "container", "--format", "{{.Id}} {{.State.StartedAt}}", self.container])
        text = response.decode("ascii").strip()
        parts = text.split()
        if len(parts) != 2 or ORIGIN.fullmatch(parts[0]) is None:
            raise SourceUnavailable("malformed container inspection response")
        body = self.call(["exec", parts[0], "sh", "-c", READ_SCRIPT, "wazuh-local-collector", self.source,
                          cursor["inode"] or "", str(cursor["offset"]), str(len(bytes.fromhex(cursor["anchor"]))),
                          str(limit), start_mode])
        header, _, payload = body.partition(b"\n")
        try:
            mode, entry, active, size, start, count = header.decode("ascii").split()
            size, start, count = map(int, (size, start, count))
            if (mode not in {"active", "old", "lost"} or not SOURCE_ID.fullmatch(entry)
                    or not SOURCE_ID.fullmatch(active) or not 0 <= start <= size or count != len(payload)
                    or count > limit + ANCHOR or start + count > size):
                raise ValueError("invalid read response")
        except (UnicodeError, ValueError) as exc:
            raise SourceUnavailable("short or malformed Docker source read; cursor retained") from exc
        return Read(mode, entry, active, size, start, payload, text)


@contextmanager
def lock(path):
    with path.open("a+b") as stream:
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write(b"\0")
            stream.flush()
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            acquire = lambda: msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            release = lambda: msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            acquire = lambda: fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            release = lambda: fcntl.flock(stream, fcntl.LOCK_UN)
        try:
            acquire()
        except OSError as exc:
            raise ValueError("operation already running for this acquisition") from exc
        try:
            yield
        finally:
            stream.seek(0)
            release()


@contextmanager
def connect(directory):
    path = directory / "spool.sqlite"
    if not path.is_file():
        raise ValueError("spool has not been initialized")
    db = sqlite3.connect(path, timeout=15)
    try:
        db.execute("PRAGMA synchronous=FULL")
        with db:
            yield db
    finally:
        db.close()


def initialize(directory, acquisition_id, metadata, source, container, start_mode):
    if start_mode not in ("end", "beginning"):
        raise ValueError("invalid start mode")
    definition = {"schema": SCHEMA, "acquisition_id": name_token(acquisition_id), "collector_version": VERSION,
                  "source_path": domain_path(source), "container": name_token(container), "start_mode": start_mode,
                  "declaration": declaration(metadata), "initialized_at_utc": now(), "provenance_status": "declared_unverified"}
    directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    with sqlite3.connect(directory / "spool.sqlite") as db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), document BLOB NOT NULL);
            CREATE TABLE chunks (sequence INTEGER PRIMARY KEY, header BLOB NOT NULL, payload BLOB NOT NULL,
                                 acknowledged INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE seen (identity TEXT NOT NULL, content TEXT NOT NULL, PRIMARY KEY(identity, content));
            CREATE TABLE notices (sequence INTEGER PRIMARY KEY, document BLOB NOT NULL);
        """)
        state = {"definition": definition, "cursor": {"inode": None, "offset": 0, "anchor": ""},
                 "source_origin": None, "source_window_start_utc": None, "last_source_read_utc": None,
                 "last_source_size": None, "last_source_pending_bytes": None, "active_read_complete": False,
                 "first_event_utc": None, "last_event_utc": None, "observer_starts": {}, "warm_clock_witness": False,
                 "sequence": 0, "event_count": 0, "duplicate_count": 0,
                 "invalid_count": 0, "identity_conflict_count": 0, "payload_bytes": 0, "gap_count": 0,
                 "discard": False, "initial_old_partial": False, "old_eof": None, "rotation_successor": None,
                 "unavailable_since_utc": None, "stop_requested": False,
                 "finalized_at_utc": None, "final_acknowledged": False}
        db.execute("INSERT INTO state VALUES (1, ?)", (json_bytes(state),))
    return definition


def read_state(db):
    return decode(db.execute("SELECT document FROM state WHERE id=1").fetchone()[0])


def store_state(db, state):
    db.execute("UPDATE state SET document=? WHERE id=1", (json_bytes(state),))


def notice(db, state, kind, *, gap=False, **details):
    data = {"kind": kind, "observed_at_utc": now(), "after_event_count": state["event_count"],
            "continuity_reset": gap, **details}
    db.execute("INSERT INTO notices(document) VALUES (?)", (json_bytes(data),))
    if gap:
        state["gap_count"] += 1
        state["observer_starts"].clear()


def update_cursor(state, inode, data, end_index, start):
    state["cursor"] = {"inode": inode, "offset": start + end_index,
                       "anchor": data[max(0, end_index-ANCHOR):end_index].hex()}


def count_event(state, document, observed):
    text = observed.isoformat()
    state["first_event_utc"] = min(state["first_event_utc"] or text, text)
    state["last_event_utc"] = max(state["last_event_utc"] or text, text)
    agent = object_value(document.get("agent"))
    identity = agent.get("id") or agent.get("ip")
    if identity:
        observer = checksum(json_bytes((object_value(document.get("manager")).get("name"), identity)))
        previous = state["observer_starts"].get(observer)
        if previous is None:
            if len(state["observer_starts"]) >= 4096:
                state["observer_starts"].clear()
            state["observer_starts"][observer] = text, text
        elif text < previous[1]:
            state["observer_starts"][observer] = previous[1], previous[1]
        else:
            if (observed - clock(previous[0])).total_seconds() >= 300:
                state["warm_clock_witness"] = True
            state["observer_starts"][observer] = previous[0], text
    state["event_count"] += 1


def consume(db, state, read, begin):
    cursor, accepted = state["cursor"], []
    end = read.payload.rfind(b"\n") + 1
    if state["initial_old_partial"]:
        first = read.payload.find(b"\n", begin)
        if first < 0:
            update_cursor(state, read.inode, read.payload, len(read.payload), read.start)
            return 0
        begin = first + 1
        state["initial_old_partial"] = False
    if state["discard"]:
        first = read.payload.find(b"\n", begin)
        if first < 0:
            update_cursor(state, read.inode, read.payload, len(read.payload), read.start)
            return 0
        begin = first + 1
        state["discard"] = False
    first_event = state["event_count"] + 1
    position = begin
    for body in read.payload[begin:max(end, begin)].split(b"\n")[:-1]:
        line = body + b"\n"
        lineno_from = read.start + position
        position += len(line)
        try:
            document, observed = alert(line)
            identity, content = alert_identity(document, observed)
        except (ValueError, UnicodeError, OverflowError, RecursionError):
            state["invalid_count"] += 1
            notice(db, state, "invalid_manager_line", gap=True, inode=read.inode, from_offset=lineno_from,
                   to_offset=read.start + position)
            continue
        known = db.execute("SELECT content FROM seen WHERE identity=?", (identity,)).fetchall()
        if (content,) in known:
            state["duplicate_count"] += 1
            continue
        if known:
            state["identity_conflict_count"] += 1
            notice(db, state, "same_manager_identity_different_payload", gap=True, inode=read.inode,
                   from_offset=lineno_from, to_offset=read.start+position)
        db.execute("INSERT INTO seen VALUES (?,?)", (identity, content))
        count_event(state, document, observed)
        accepted.append(line)
    if len(read.payload) - position > MAX_LINE:
        state["invalid_count"] += 1
        notice(db, state, "oversize_partial_line", gap=True, inode=read.inode,
               from_offset=read.start + position)
        state["discard"] = True
        position = len(read.payload)
    update_cursor(state, read.inode, read.payload, position, read.start)
    if accepted:
        payload = b"".join(accepted)
        state["sequence"] += 1
        state["payload_bytes"] += len(payload)
        header = {"sequence": state["sequence"], "sha256": checksum(payload), "bytes": len(payload),
                  "events": len(accepted), "first_event": first_event, "inode": read.inode,
                  "source_from_offset": read.start+begin, "source_to_offset": state["cursor"]["offset"]}
        db.execute("INSERT INTO chunks(sequence,header,payload) VALUES (?,?,?)",
                   (state["sequence"], json_bytes(header), payload))
    return len(accepted)


def poll(directory, source, limit=MAX_READ, max_spool_bytes=1024**3):
    with connect(directory) as db:
        state = read_state(db)
        if state["finalized_at_utc"]:
            raise ValueError("acquisition is finalized")
        if state["stop_requested"]:
            return {"stopped": True}
        if state["payload_bytes"] + limit > max_spool_bytes:
            db.execute("BEGIN IMMEDIATE")
            state = read_state(db)
            if state["unavailable_since_utc"] is None:
                state["unavailable_since_utc"] = now()
                notice(db, state, "collector_paused_at_spool_limit")
            state["active_read_complete"] = False
            store_state(db, state)
            db.commit()
            raise ValueError("spool limit reached; retain files and increase the collection limit before resume")
        cursor = state["cursor"]
        try:
            read = source.read(cursor, state["definition"]["start_mode"], limit)
        except SourceUnavailable:
            db.execute("BEGIN IMMEDIATE")
            state = read_state(db)
            state["unavailable_since_utc"] = state["unavailable_since_utc"] or now()
            state["active_read_complete"] = False
            store_state(db, state)
            return {"available": False}
        db.execute("BEGIN IMMEDIATE")
        state = read_state(db)
        if state["stop_requested"]:
            return {"stopped": True}
        cursor = state["cursor"]
        moment = now()
        if state["source_origin"] and state["source_origin"] != read.origin:
            notice(db, state, "container_started_again", previous=state["source_origin"], current=read.origin)
        state["source_origin"] = read.origin
        state["last_source_read_utc"] = moment
        state["last_source_size"] = read.size
        state["active_read_complete"] = False
        if state["unavailable_since_utc"]:
            notice(db, state, "source_unavailable_then_restored", gap=True,
                   since_utc=state["unavailable_since_utc"], alert_loss_confirmed=False)
            state["unavailable_since_utc"] = None
        if state["source_window_start_utc"] is None:
            state["source_window_start_utc"] = moment
            if state["definition"]["start_mode"] == "end":
                state["initial_old_partial"] = bool(read.size and not read.payload.endswith(b"\n"))
                update_cursor(state, read.inode, read.payload, len(read.payload), read.start)
                state["last_source_pending_bytes"] = 0
                state["active_read_complete"] = not state["initial_old_partial"]
                store_state(db, state)
                return {"available": True, "complete": state["active_read_complete"], "events": 0}
        prefix = bytes.fromhex(cursor["anchor"])
        successor = state.get("rotation_successor")
        gap = ("rotated_inode_unavailable" if read.mode == "lost" else
               "source_truncated_or_anchor_changed" if cursor["inode"] and (
                   read.size < cursor["offset"] or read.start != cursor["offset"] - len(prefix)
                   or not read.payload.startswith(prefix)) else None)
        if gap:
            notice(db, state, gap, gap=True, previous_inode=cursor["inode"],
                   previous_offset=cursor["offset"], active_inode=read.active_inode)
            state["discard"] = state["initial_old_partial"] = False
            state["old_eof"] = None
            if read.mode == "lost":
                state["rotation_successor"] = None
                if successor and successor != read.active_inode:
                    state["cursor"] = {"inode": successor, "offset": 0, "anchor": ""}
                    store_state(db, state)
                    return {"available": True, "complete": False, "events": 0}
            state["cursor"] = {"inode": read.inode, "offset": 0, "anchor": ""}
            # A failed anchor can leave this read starting in the middle of a replacement file.
            if read.start:
                store_state(db, state)
                return {"available": True, "complete": False, "events": 0}
            prefix = b""
        events = consume(db, state, read, len(prefix))
        cursor = state["cursor"]
        pending = read.size - cursor["offset"]
        complete_bytes = read.start + len(read.payload) == read.size
        if read.mode == "old" and not successor:
            successor = state["rotation_successor"] = read.active_inode
        if read.mode == "old" and complete_bytes and (pending == 0 or b"\n" not in read.payload[-pending:]):
            end = [read.inode, read.size, checksum(read.payload[max(0, len(read.payload)-ANCHOR):])]
            if state["old_eof"] == end:
                if pending or state["discard"] or state["initial_old_partial"]:
                    notice(db, state, "rotated_file_ended_with_uncommitted_fragment", gap=True,
                           inode=read.inode, from_offset=cursor["offset"], to_offset=read.size)
                    state["discard"] = state["initial_old_partial"] = False
                notice(db, state, "readable_rotated_inode_drained", inode=read.inode,
                       drained_offset=read.size, next_inode=successor)
                state["cursor"] = {"inode": successor, "offset": 0, "anchor": ""}
                state["rotation_successor"] = None
                state["old_eof"] = None
            else:
                state["old_eof"] = end
        else:
            state["old_eof"] = None
        state["last_source_pending_bytes"] = pending
        state["active_read_complete"] = (read.mode != "old" and pending == 0 and
                                         not state["discard"] and not state["initial_old_partial"])
        store_state(db, state)
    return {"available": True, "complete": state["active_read_complete"], "events": events}


def request_stop(directory, requested=True):
    with connect(directory) as db:
        db.execute("BEGIN IMMEDIATE")
        state = read_state(db)
        state["stop_requested"] = requested
        store_state(db, state)


def status(directory):
    with connect(directory) as db:
        data = read_state(db)
        data["pending_chunks"] = db.execute("SELECT COUNT(*) FROM chunks WHERE acknowledged=0").fetchone()[0]
        data["recent_notices"] = [decode(row[0]) for row in db.execute(
            "SELECT document FROM notices ORDER BY sequence DESC LIMIT 10")]
    data.pop("observer_starts")
    return data


def build_source(directory):
    with connect(directory) as db:
        metadata = read_state(db)["definition"]
    return DockerSource(metadata["container"], metadata["source_path"])


def collect(directory, source, interval, capacity, once=False):
    with lock(directory / "collector.lock"):
        request_stop(directory, False)
        last = None
        try:
            while True:
                result = poll(directory, source, max_spool_bytes=capacity)
                if "stopped" in result:
                    break
                if result.get("available") != last or result.get("events"):
                    print(json_bytes(result).decode("ascii"), flush=True)
                last = result.get("available")
                if once:
                    break
                # Drain backlog immediately. Delay while at EOF, partial or disconnected.
                if result.get("complete") or not result.get("events"):
                    sleep(interval)
        except KeyboardInterrupt:
            pass


def finalize(directory, source, drain_seconds, capacity, seal_with_gap=False):
    with lock(directory / "collector.lock"):
        with connect(directory) as db:
            if read_state(db)["finalized_at_utc"]:
                return status(directory)
        request_stop(directory, False)
        deadline = monotonic() + drain_seconds
        complete = False
        problem = "source unavailable or final line incomplete"
        while True:
            try:
                result = poll(directory, source, max_spool_bytes=capacity)
                complete = result.get("complete", False)
            except ValueError as exc:
                problem = str(exc)
                break
            if complete or result.get("stopped") or monotonic() >= deadline:
                break
            if not result.get("events"):
                sleep(0.2)
        if not complete and not seal_with_gap:
            raise ValueError(f"{problem}; acquisition stays open (use --seal-with-gap to record an incomplete ending)")
        with connect(directory) as db:
            db.execute("BEGIN IMMEDIATE")
            state = read_state(db)
            if state["last_source_read_utc"] is None:
                raise ValueError("acquisition has never obtained a readable source cursor")
            if not complete:
                notice(db, state, "sealed_with_unobserved_or_partial_source_tail", gap=True,
                       last_success_utc=state["last_source_read_utc"],
                       unavailable_since_utc=state["unavailable_since_utc"],
                       pending_bytes_at_last_read=state["last_source_pending_bytes"])
            state["finalized_at_utc"] = now()
            state["stop_requested"] = True
            store_state(db, state)
    return status(directory)


def final_header(db, state):
    metadata = state["definition"] | {
        "start_utc": state["source_window_start_utc"], "end_utc": state["last_source_read_utc"],
        "finalized_at_utc": state["finalized_at_utc"], "first_event_utc": state["first_event_utc"],
        "last_event_utc": state["last_event_utc"], "final_source_cursor": state["cursor"],
        "event_count": state["event_count"], "duplicate_count": state["duplicate_count"],
        "collection_gap_count": state["gap_count"],
        "warm_history_availability": "clock_witness_300s_requires_analyzer" if state["warm_clock_witness"] else "no_300s_clock_witness",
    }
    stats = {key: state[key] for key in ("event_count", "duplicate_count", "identity_conflict_count", "invalid_count",
                                         "gap_count", "payload_bytes")}
    stats["notices"] = [decode(row[0]) for row in db.execute("SELECT document FROM notices ORDER BY sequence")]
    return {"action": "finalize", "definition": state["definition"], "metadata": metadata, "stats": stats,
            "chunks": [decode(row[0]) for row in db.execute("SELECT header FROM chunks ORDER BY sequence")]}


class SSHTransport:
    def __init__(self, destination, receiver, root, command=("ssh",)):
        if not SSH_PEER.fullmatch(destination):
            raise ValueError("invalid SSH destination")
        self.command = [*command, "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                        "-o", "ConnectTimeout=5", destination,
                        shlex.join(["python3", domain_path(receiver), "receive", "--root", domain_path(root)])]

    def send(self, header, payload):
        request = json_bytes(header)
        if len(request) >= MAX_HEADER:
            raise ValueError("transfer header exceeds limit")
        try:
            result = subprocess.run(self.command, input=request+b"\n"+payload, capture_output=True, check=True, timeout=90)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SourceUnavailable("SSH unavailable; completed chunks remain queued") from exc
        except subprocess.CalledProcessError as exc:
            # Exit codes from OpenSSH and from the receiver share one status channel.
            if exc.returncode == 255:
                raise SourceUnavailable("SSH connection rejected or unavailable; completed chunks remain queued") from exc
            raise ValueError(f"Ubuntu receiver rejected transfer (exit {exc.returncode}); spool retained") from exc
        try:
            answer = decode(result.stdout)
        except (UnicodeError, ValueError) as exc:
            raise ValueError("invalid Ubuntu intake acknowledgment; spool retained") from exc
        if (not isinstance(answer, dict) or answer.get("receipt_sha256") != checksum(request)
                or answer.get("acquisition_id") != header["definition"]["acquisition_id"]):
            raise ValueError("Ubuntu intake acknowledgment mismatch; spool retained")


def push_pending(directory, transport):
    with lock(directory / "transfer.lock"):
        sent = 0
        while True:
            with connect(directory) as db:
                state = read_state(db)
                chunk = db.execute("SELECT sequence,header,payload FROM chunks WHERE acknowledged=0 ORDER BY sequence LIMIT 1").fetchone()
                header = (final_header(db, state) if chunk is None and state["finalized_at_utc"]
                          and not state["final_acknowledged"] else None)
            if header:
                transport.send(header, b"")
                with connect(directory) as update:
                    update.execute("BEGIN IMMEDIATE")
                    latest = read_state(update)
                    latest["final_acknowledged"] = True
                    store_state(update, latest)
                return {"sent_chunks": sent, "published": True}
            if chunk is None:
                return {"sent_chunks": sent, "published": state["final_acknowledged"]}
            sequence, header, payload = chunk
            transport.send({"action": "chunk", "definition": state["definition"], "chunk": decode(header)}, payload)
            with connect(directory) as db:
                db.execute("UPDATE chunks SET acknowledged=1 WHERE sequence=?", (sequence,))
            sent += 1


def exclusive(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def write_doc(path, value):
    exclusive(path, json_bytes(value) + b"\n")


def sync_dir(path):
    # Intake runs on Linux, where directory fsync makes each rename durable.
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def valid_chunk(item):
    fields = ("sequence", "bytes", "events", "first_event", "source_from_offset", "source_to_offset")
    if (not isinstance(item, dict) or any(type(item.get(key)) is not int or item[key] < 0 for key in fields)
            or not isinstance(item.get("sha256"), str) or not HASH.fullmatch(item["sha256"])
            or not isinstance(item.get("inode"), str) or not SOURCE_ID.fullmatch(item["inode"])
            or not (1 <= item["sequence"] <= 10_000_000 and 0 < item["bytes"] <= MAX_READ
                    and item["events"] > 0 and item["first_event"] > 0
                    and item["source_to_offset"] - item["source_from_offset"] >= item["bytes"])):
        raise ValueError("invalid chunk descriptor")
    return item


def check_payload(body, item):
    if len(body) != item["bytes"] or checksum(body) != item["sha256"] or not body.endswith(b"\n"):
        raise ValueError("chunk length or checksum mismatch")
    lines = body.split(b"\n")[:-1]
    for line in lines:
        alert(line+b"\n")
    if len(lines) != item["events"]:
        raise ValueError("chunk record count mismatch")


def incoming_dir(folder, name):
    result = folder / name
    if result.is_symlink():
        raise ValueError("intake refuses symlinked directories")
    result.mkdir(exist_ok=True, mode=0o700)
    sync_dir(folder)
    return result


def store_chunk(chunks, item, payload):
    path = chunks / f"{item['sequence']:08d}"
    if path.exists():
        if decode((path / "chunk.json").read_bytes()) != item or file_sha(path / "alerts.jsonl") != item["sha256"]:
            raise ValueError("conflicting retry for immutable chunk")
        return
    with TemporaryDirectory(dir=chunks, prefix=".chunk-") as directory:
        stage = Path(directory) / "complete"
        stage.mkdir(mode=0o700)
        write_doc(stage / "chunk.json", item)
        exclusive(stage / "alerts.jsonl", payload)
        sync_dir(stage)
        stage.rename(path)
        sync_dir(chunks)


def finalize_intake(acquisitions, chunks, published, request, receipt):
    if published.is_dir():
        doc = decode((published / "metadata.json").read_bytes())
        if doc.get("receipt_sha256") != receipt:
            raise ValueError("conflicting finalize for published acquisition")
        validate_published(published)
        return
    entries = request.get("chunks")
    stats = request.get("stats")
    metadata = request.get("metadata")
    definition = request["definition"]
    if (not isinstance(entries, list) or not isinstance(stats, dict) or not isinstance(metadata, dict)
            or any(metadata.get(key) != value for key, value in definition.items())):
        raise ValueError("invalid acquisition manifest")
    entries = [valid_chunk(item) for item in entries]
    clock(metadata.get("finalized_at_utc"))
    clock(metadata.get("start_utc"))
    clock(metadata.get("end_utc"))
    if clock(metadata["end_utc"]) < clock(metadata["start_utc"]):
        raise ValueError("invalid acquisition collection window")
    expected_names = {f"{item['sequence']:08d}" for item in entries}
    present = {directory.name for directory in chunks.iterdir() if re.fullmatch(r"\d{8}", directory.name)}
    if present != expected_names:
        raise ValueError("missing or unexpected intake chunks")
    if [item["sequence"] for item in entries] != list(range(1, len(entries)+1)):
        raise ValueError("non-contiguous finalized sequence")
    counters = ("event_count", "duplicate_count", "identity_conflict_count", "invalid_count", "gap_count", "payload_bytes")
    if any(type(stats.get(key)) is not int or stats[key] < 0 for key in counters):
        raise ValueError("invalid finalized statistics")
    if (metadata.get("event_count") != stats.get("event_count")
            or metadata.get("duplicate_count") != stats.get("duplicate_count")
            or metadata.get("collection_gap_count") != stats.get("gap_count")
            or sum(item["bytes"] for item in entries) != stats["payload_bytes"]
            or sum(item["events"] for item in entries) != stats["event_count"]):
        raise ValueError("finalized statistics disagree with chunk totals")
    notices = stats.get("notices")
    if (not isinstance(notices, list) or any(
            not isinstance(item, dict) or type(item.get("after_event_count")) is not int
            or not 0 <= item["after_event_count"] <= stats["event_count"]
            or type(item.get("continuity_reset")) is not bool for item in notices)
            or sum(item["continuity_reset"] for item in notices) != stats["gap_count"]):
        raise ValueError("invalid collection gap manifest")
    with TemporaryDirectory(dir=acquisitions, prefix=".publish-") as directory:
        stage = Path(directory) / "complete"
        stage.mkdir(mode=0o700)
        count = 0
        with (stage / "alerts.jsonl").open("xb") as stream:
            for item in entries:
                chunk = chunks / f"{item['sequence']:08d}"
                if decode((chunk / "chunk.json").read_bytes()) != item or item["first_event"] != count+1:
                    raise ValueError("intake chunk headers disagree or event sequence has a gap")
                payload = (chunk / "alerts.jsonl").read_bytes()
                check_payload(payload, item)
                stream.write(payload)
                count += item["events"]
            stream.flush()
            os.fsync(stream.fileno())
        write_doc(stage / "metadata.json", metadata | {"receipt_sha256": receipt, "chunk_count": len(entries)})
        write_doc(stage / "collection_stats.json", stats | {"chunks": entries})
        files = ("alerts.jsonl", "metadata.json", "collection_stats.json")
        exclusive(stage/"SHA256SUMS", "".join(f"{file_sha(stage/name)}  {name}\n" for name in files).encode("ascii"))
        sync_dir(stage)
        stage.rename(published)
        sync_dir(acquisitions)


def receive(root, stream):
    raw = stream.readline(MAX_HEADER)
    if not raw.endswith(b"\n") or len(raw) >= MAX_HEADER:
        raise ValueError("incomplete or oversized transfer frame")
    frame = decode(raw)
    if not isinstance(frame, dict) or not isinstance(frame.get("definition"), dict):
        raise ValueError("missing acquisition definition")
    definition = frame["definition"]
    aid = name_token(definition.get("acquisition_id"))
    if (definition.get("schema") != SCHEMA or definition.get("provenance_status") != "declared_unverified"
            or definition.get("collector_version") != VERSION or definition.get("start_mode") not in ("end", "beginning")):
        raise ValueError("invalid acquisition schema or provenance status")
    domain_path(definition.get("source_path"))
    name_token(definition.get("container"))
    clock(definition.get("initialized_at_utc"))
    declaration(definition.get("declaration"))
    receipt = checksum(raw[:-1])
    action = frame.get("action")
    if action == "chunk":
        item = valid_chunk(frame.get("chunk"))
        payload = stream.read(item["bytes"] + 1)
        check_payload(payload, item)
    elif action == "finalize":
        if stream.read(1):
            raise ValueError("finalization frame contains unexpected payload")
    else:
        raise ValueError("unknown intake action")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    acquisitions = incoming_dir(root, "acquisitions")
    location = incoming_dir(incoming_dir(root, ".incoming"), aid)
    published = acquisitions / aid
    if published.is_symlink():
        raise ValueError("intake refuses symlinked acquisition")
    with lock(location / "intake.lock"):
        pin = location / "definition.json"
        if pin.exists():
            if decode(pin.read_bytes()) != definition:
                raise ValueError("acquisition definition cannot be changed")
        else:
            write_doc(pin, definition)
            sync_dir(location)
        chunks = incoming_dir(location, "chunks")
        if action == "chunk":
            if published.exists() and not (chunks / f"{item['sequence']:08d}").exists():
                raise ValueError("published acquisition is immutable")
            store_chunk(chunks, item, payload)
        else:
            finalize_intake(acquisitions, chunks, published, frame, receipt)
    return {"acquisition_id": aid, "receipt_sha256": receipt}


def validate_published(path):
    """Verify the exact dataset files and manifest before downstream admission."""
    expected = {"alerts.jsonl", "metadata.json", "collection_stats.json"}
    inventory = {}
    for line in (path / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        value, name = line.split("  ", 1)
        if name not in expected or name in inventory or not HASH.fullmatch(value):
            raise ValueError("invalid published checksum inventory")
        inventory[name] = value
    if set(inventory) != expected or any(
            (path/name).is_symlink() or file_sha(path/name) != value for name, value in inventory.items()):
        raise ValueError("published acquisition checksum mismatch")
    meta = decode((path/"metadata.json").read_bytes())
    stats = decode((path/"collection_stats.json").read_bytes())
    if (meta.get("schema") != SCHEMA or meta.get("acquisition_id") != path.name
            or stats.get("event_count") != meta.get("event_count") or
            stats.get("gap_count") != meta.get("collection_gap_count")):
        raise ValueError("published acquisition manifest mismatch")
    declaration(meta.get("declaration"))
    return meta, stats, inventory


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init")
    init.add_argument("--acquisition", required=True)
    init.add_argument("--metadata", type=Path, required=True)
    init.add_argument("--container", default="wazuh-manager")
    init.add_argument("--source", default=DEFAULT_SOURCE)
    init.add_argument("--start-at", choices=("end", "beginning"), default="end")
    run = sub.add_parser("run", aliases=["resume"])
    run.add_argument("--interval", type=float, default=2.0)
    run.add_argument("--once", action="store_true")
    finish = sub.add_parser("finalize")
    finish.add_argument("--drain-seconds", type=float, default=30.0)
    finish.add_argument("--seal-with-gap", action="store_true")
    push = sub.add_parser("push")
    push.add_argument("--destination", required=True)
    push.add_argument("--receiver", required=True)
    push.add_argument("--root", required=True)
    push.add_argument("--watch", action="store_true")
    for command in (run, finish):
        command.add_argument("--max-spool-mib", type=int, default=1024)
    for command in (init, run, finish, push, sub.add_parser("status"), sub.add_parser("stop")):
        command.add_argument("--spool", type=Path, required=True)
    sub.add_parser("receive").add_argument("--root", type=Path, required=True)
    return cli


def main():
    args = parser().parse_args()
    try:
        if args.command == "receive":
            result = receive(args.root, sys.stdin.buffer)
        elif args.command == "init":
            result = initialize(args.spool, args.acquisition, decode(args.metadata.read_bytes()),
                                args.source, args.container, args.start_at)
        elif args.command == "status":
            result = status(args.spool)
        elif args.command == "stop":
            request_stop(args.spool)
            result = {"stop_requested": True}
        elif args.command in ("run", "resume", "finalize"):
            if not 8 <= args.max_spool_mib <= 65536:
                raise ValueError("--max-spool-mib must be between 8 and 65536")
            source, capacity = build_source(args.spool), args.max_spool_mib * 1024**2
            if args.command == "finalize":
                if not 0 <= args.drain_seconds <= 600:
                    raise ValueError("invalid final drain limit")
                result = finalize(args.spool, source, args.drain_seconds, capacity, args.seal_with_gap)
            else:
                if not 0.2 <= args.interval <= 60:
                    raise ValueError("invalid polling interval")
                collect(args.spool, source, args.interval, capacity, args.once)
                return
        else:
            transport = SSHTransport(args.destination, args.receiver, args.root)
            while True:
                try:
                    result = push_pending(args.spool, transport)
                except SourceUnavailable:
                    if not args.watch:
                        raise
                    print("SSH unavailable; queued chunks retained", file=sys.stderr, flush=True)
                    sleep(5)
                    continue
                if not args.watch or result["published"]:
                    break
                if result["sent_chunks"]:
                    print(json_bytes(result).decode("ascii"), flush=True)
                sleep(2)
        print(json_bytes(result).decode("ascii"))
    except KeyboardInterrupt:
        return
    except (OSError, ValueError, sqlite3.Error, SourceUnavailable) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

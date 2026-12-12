"""Local read-only file shadow with durable JSONL checkpoints."""
from collections import Counter, OrderedDict, deque
import fcntl
from hashlib import sha256
import heapq
import json
import os

from .anomaly import Observation, prioritize
from .features import Window
from .generalized import SHADOW_SCHEMA as GENERALIZED_SCHEMA
from .native_behavior import UNIFIED

MAX_LINE = 256 * 1024
CHECKPOINT = "ssh-if-shadow-checkpoint-1"


def file_id(stat):
    return [stat.st_dev, stat.st_ino]


def anchor(stream, position):
    size = min(position, 256)
    stream.seek(position - size)
    return sha256(stream.read(size)).hexdigest()


def pack(observe):
    return {"sequence": observe.sequence, "coverage_start": observe.coverage_start,
            "watermark": observe.history.watermark if observe.history.buckets else None,
            "keys": [[k, t, list(a.events), list(b.events)]
                     for k, (t, a, b) in observe.history.buckets.items()],
            "recent": list(observe.recent), "representations": list(observe.representations.items()),
            "stats": dict(observe.history.stats)}


def window(items):
    events = deque(tuple(x) for x in items)
    return Window(events, Counter(x[1] for x in events), Counter(x[2] for x in events),
                  Counter(x[3] for x in events))


def restore(partition, state):
    observe = Observation(partition, state["coverage_start"])
    observe.sequence = state["sequence"]
    observe.recent = OrderedDict.fromkeys(state["recent"])
    observe.representations = OrderedDict(state["representations"])
    observe.history.buckets = OrderedDict((tuple(k), (t, window(a), window(b))) for k, t, a, b in state["keys"])
    observe.history.stats.update(state["stats"])
    if state["watermark"] is not None:
        observe.history.watermark = state["watermark"]
    return observe


def save(path, state):
    staged = path.with_suffix(".next")
    with staged.open("w", encoding="utf-8") as f:
        json.dump(state, f, allow_nan=False, separators=(",", ":"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(staged, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def resolve_cursor(source, old_id):
    try:
        current = source.stat()
    except FileNotFoundError:
        current = None
    if current is not None and (old_id is None or file_id(current) == old_id):
        return source, False
    if old_id is None:
        raise ValueError("source unavailable")
    for member in source.parent.iterdir():
        try:
            if member.is_file() and file_id(member.stat()) == old_id:
                return member, True
        except FileNotFoundError:
            continue
    raise ValueError("rotated source inode unavailable; preserve old file and pause shadow")


def poll(source, work, partition, scorer, config, *, bundle_fingerprint=None, limit=128, max_output_bytes=64 << 20,
         processor=None):
    if not 1 <= limit <= 512 or max_output_bytes < 1:
        raise ValueError("invalid shadow batch or output cap")
    source = source.absolute()
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any((work / name).is_symlink() for name in ("writer.lock", "rank-input.jsonl", "checkpoint.json", "checkpoint.next")):
        raise ValueError("shadow state files must not be symlinks")
    journal = work / "rank-input.jsonl"
    if source.resolve() == journal.resolve() or (journal.exists() and source.exists() and journal.samefile(source)):
        raise ValueError("shadow input and output must be different files")
    with (work / "writer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return _poll(source, work, partition, scorer, config, bundle_fingerprint, limit, max_output_bytes, processor)


def _poll(source, work, partition, scorer, config, bundle_fingerprint, limit, max_output_bytes, processor):
    journal, checkpoint = work / "rank-input.jsonl", work / "checkpoint.json"
    binding = {"schema": CHECKPOINT, "source": str(source), "partition": partition,
               "bundle": bundle_fingerprint, "hybrid": config["hybrid"]}
    if processor is not None:
        binding["schema"] = processor.schema
    pack_state = pack if processor is None else processor.pack
    if checkpoint.exists():
        state = json.loads(checkpoint.read_text())
        if state["binding"] != binding:
            raise ValueError("shadow checkpoint configuration mismatch")
    else:
        if journal.exists():
            raise ValueError("journal exists without a checkpoint")
        state = {"binding": binding, "inode": None, "offset": 0, "anchor": None, "output_bytes": 0,
                 "observation": pack_state(Observation(partition) if processor is None else processor)}
        save(checkpoint, state)
    if processor is None:
        observe = restore(partition, state["observation"])
    else:
        processor.restore(state["observation"])
        observe = processor
    counts = Counter()
    consumed = 0
    mode = "r+b" if journal.exists() else "x+b"
    with journal.open(mode) as writer:
        writer.seek(0, os.SEEK_END)
        if writer.tell() < state["output_bytes"]:
            raise ValueError("committed JSONL output missing or truncated")
        writer.truncate(state["output_bytes"])
        writer.seek(state["output_bytes"])
        while consumed < limit:
            path, rotating = resolve_cursor(source, state["inode"])
            with path.open("rb") as reader:
                info = os.fstat(reader.fileno())
                identity = file_id(info)
                if state["inode"] is not None and identity != state["inode"]:
                    raise ValueError("input changed while opening; retry poll")
                if info.st_size < state["offset"] or (
                        state["anchor"] is not None and anchor(reader, state["offset"]) != state["anchor"]):
                    raise ValueError("source truncated or changed since checkpoint")
                reader.seek(state["offset"])
                state["inode"] = identity
                while consumed < limit:
                    line = reader.readline(MAX_LINE + 1)
                    if len(line) > MAX_LINE:
                        raise ValueError("oversize alert record at cursor")
                    if not line:
                        break
                    if not line.endswith(b"\n"):
                        if rotating:
                            raise ValueError("rotated source has an incomplete final record")
                        reader.seek(-len(line), os.SEEK_CUR)
                        break
                    try:
                        record = json.loads(line)
                    except (ValueError, UnicodeError):
                        record = None
                    if processor is None:
                        row, sample, _, _ = observe.accept(record)
                        row = prioritize(row, sample, scorer, config["hybrid"])
                    else:
                        row = processor.process(record)
                    encoded = (json.dumps(row, allow_nan=False, separators=(",", ":")) + "\n").encode()
                    if writer.tell() + len(encoded) > max_output_bytes:
                        raise ValueError("shadow output cap reached")
                    writer.write(encoded)
                    consumed += 1
                    counts[row["score_status"]] += 1
                state["offset"] = reader.tell()
                state["anchor"] = anchor(reader, state["offset"])
            if not rotating or consumed >= limit or not source.exists():
                break
            state.update(inode=None, offset=0, anchor=None)
        if consumed or state["inode"] is not None:
            writer.flush()
            os.fsync(writer.fileno())
            state["output_bytes"] = writer.tell()
            state["observation"] = pack_state(observe)
            save(checkpoint, state)
    return {"consumed": consumed, "statuses": dict(counts), "history": dict(observe.history.stats),
            "batch_limit_reached": consumed == limit, "output_bytes": state["output_bytes"]}


def queue(path, field, top, *, include_abstained=None):
    if not 1 <= top <= 1000:
        raise ValueError("invalid queue length")
    checkpoint = path.parent / "checkpoint.json"
    if checkpoint.exists() and path.name == "rank-input.jsonl":
        end = json.loads(checkpoint.read_text())["output_bytes"]
    else:
        end = path.stat().st_size
    heap = []
    with path.open("rb") as f:
        while f.tell() < end:
            row = json.loads(f.readline(MAX_LINE + 1))
            val = row.get(field)
            level = row["wazuh_level"]
            preserve = field == "hybrid_priority_score" and level is not None and level >= 12
            keep_unscored = row.get("schema") in (UNIFIED, GENERALIZED_SCHEMA) if include_abstained is None else include_abstained
            if row["score_status"] == "duplicate" and not keep_unscored:
                continue
            lane = 1
            if preserve:
                row["queue_lane"] = "wazuh_high_severity"
                # This lane keeps Wazuh order irrespective of model score or availability.
                val = level
                lane = 2
            elif val is None:
                if not keep_unscored:
                    continue
                row["queue_lane"] = "wazuh_severity_fallback"
                val = level if level is not None else -1
                lane = 0
            else:
                row["queue_lane"] = field
            item = (lane, val, -f.tell(), row)
            if len(heap) < top:
                heapq.heappush(heap, item)
            elif item[:3] > heap[0][:3]:
                heapq.heapreplace(heap, item)
    return [row for _, _, _, row in sorted(heap, reverse=True)]

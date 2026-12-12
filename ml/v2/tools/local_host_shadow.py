"""Read-only Agent 001 shadow adapter for the frozen Local H-G2 Pooled model."""

import argparse
from collections import Counter, OrderedDict, deque
from dataclasses import asdict, dataclass
from math import isfinite
from pathlib import Path
import os
import resource
import sys
from time import perf_counter_ns, process_time, sleep

import joblib
import sklearn
from sklearn.ensemble import IsolationForest

from siem_priority import local_collection as lc, shadow
from siem_priority.anomaly import prioritize
from siem_priority.behavior import ALERT, columns, vector, wazuh_route
from siem_priority.forest import percentile
from siem_priority.generalized import HOST, NETWORK, SharedHistory, agent_key, contract_document, project_alert
from siem_priority.multi_shadow import MultiObservation

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from ml.experiments.v2_host_semantic import prototype as semantic

CONFIG = REPO / "ml/v2/config/local_host_shadow.json"
POLICY = REPO / "ml/v2/config/isolation_forest.json"
SCHEMA = "local-host-shadow-1"
RECENT = 8192
EMPTY = {"inode": None, "offset": 0, "anchor": ""}


def read(path):
    return lc.decode(path.read_bytes())


def check(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class FrozenLocalHost:
    model: IsolationForest
    reference: tuple
    candidate = "history"
    version = "local-H-G2-pooled"

    def score(self, features):
        raw = -float(self.model.score_samples([features])[0])
        check(isfinite(raw), "nonfinite frozen anomaly score")
        return raw, percentile(self.reference, raw)


def load_bundle(config, trust):
    check(trust, "Pass --trust-model only for the pinned local bundle")
    run = (REPO / config["artifact_directory"]).resolve()
    inventory = run / "inventory.json"
    contract = run.with_name(run.name + "-analysis") / "feature_contracts.json"
    for path, key in ((inventory, "inventory_sha256"), (contract, "feature_contracts_sha256"),
                      (POLICY, "scoring_policy_sha256")):
        check(lc.file_sha(path) == config[key], f"Checksum mismatch: {path}")
    expected = read(inventory)
    forest = run / "local-H-G2.joblib"
    cal = run / "local-H-G2-pooled-calibration.json"
    for path in (forest, cal, run / "admission.json"):
        check(lc.file_sha(path) == expected[path.name], f"Bundle artifact checksum mismatch: {path.name}")
    report = read(run / "admission.json")
    check(report["status"] == "READY" and not report["rejected"] and report["observer"] == config["observer"]
          and set(report["support"]["fit"]["families"]) == set(config["families"]), "Admission scope differs")
    check(read(contract) == contract_document(), "Runtime feature contract differs")
    check(sklearn.__version__ == config["scikit_learn_version"], "Frozen bundle requires the pinned scikit-learn")
    table = read(cal)
    check(set(table) == {"pooled"} and len(table["pooled"]) == report["support"]["calibration"]["selected_warm"]
          and all(type(x) in (float, int) and isfinite(x) for x in table["pooled"])
          and sorted(table["pooled"]) == table["pooled"], "Invalid pooled ECDF")
    model = joblib.load(forest)
    check(type(model) is IsolationForest and model.n_features_in_ == len(columns(HOST, "history")), "Frozen forest schema differs")
    return FrozenLocalHost(model, tuple(table["pooled"])), read(POLICY)["hybrid"]


def pack_semantic(state):
    observers = []
    for observer, s in state.observers.items():
        observers.append([observer, {
            "start": s.start, "watermark": s.watermark,
            "sessions": [[k, asdict(v)] for k, v in s.sessions.items()],
            "paths": [[k, asdict(v)] for k, v in s.paths.items()],
            "peers": [[k, list(v)] for k, v in s.peers.items()],
            "accounts": [[k, list(v)] for k, v in s.accounts.items()],
            "file_events": [[k, list(v)] for k, v in s.file_events.items()],
            "recent_ids": list(s.recent_ids),
        }])
    return {"observers": observers, "stats": dict(state.stats)}


def restore_semantic(doc):
    result = semantic.HostSemanticPrototype()
    result.stats.update(doc["stats"])
    for observer, d in doc["observers"]:
        s = semantic.Observer(d["start"], d["watermark"])
        s.sessions = OrderedDict((key, semantic.Session(**item)) for key, item in d["sessions"])
        s.paths = OrderedDict((key, semantic.FileVersion(**item)) for key, item in d["paths"])
        s.recent_ids = OrderedDict.fromkeys(tuple(item) for item in d["recent_ids"])
        for name in ("peers", "accounts", "file_events"):
            setattr(s, name, OrderedDict((key, deque((item[0], tuple(item[1]) if isinstance(item[1], list) else item[1])
                                                     for item in values)) for key, values in d[name]))
        result.observers[observer] = s
    return result


class Processor:
    def __init__(self, config, model, policy):
        self.config, self.model, self.policy = config, model, policy
        self.recent = OrderedDict()
        self.sequence = 0
        self.epoch = 0
        self.history = SharedHistory()
        self.context = semantic.HostSemanticPrototype()

    def reset_history(self):
        self.epoch += 1
        self.history = SharedHistory()
        self.context = semantic.HostSemanticPrototype()

    def pack(self):
        return {"sequence": self.sequence, "epoch": self.epoch, "recent": list(self.recent.items()),
                "scopes": MultiObservation.pack_scopes(self.history.scopes), "stats": dict(self.history.stats),
                "semantic": pack_semantic(self.context)}

    def restore(self, doc):
        self.sequence, self.epoch = doc["sequence"], doc["epoch"]
        self.recent = OrderedDict(doc["recent"])
        MultiObservation.restore_scopes(self.history.scopes, doc["scopes"])
        self.history.stats = Counter(doc["stats"])
        self.context = restore_semantic(doc["semantic"])

    def row(self, payload, observed, source):
        started = perf_counter_ns()
        self.sequence += 1
        output = {
            "schema": SCHEMA, "arrival_seq": self.sequence, "history_epoch": self.epoch, "source": source,
            "wazuh_alert_id": None, "wazuh_level": None, "severity_score": None, "identity": None,
            "observer": None, "manager_utc": None, "observed_at_utc": observed.isoformat(),
            "manager_to_observation_ms": None, "manager_to_result_ms": None,
            "route": None, "family": None, "score_status": "invalid", "history_status": None,
            "reason": "invalid_manager_record", "raw_anomaly_score": None, "normalized_anomaly_score": None,
            "hybrid_priority_score": None, "semantic_context": None, "latency_ns": {
                "frozen_features": None, "model_and_ecdf_hybrid": None, "semantic_context": None,
                "observe_total": None},
        }
        try:
            row, at = lc.alert(payload)
            key, content = lc.alert_identity(row, at)
        except (ValueError, UnicodeError, RecursionError, OverflowError):
            output["source"]["raw_sha256"] = lc.checksum(payload)
            output["latency_ns"]["observe_total"] = perf_counter_ns() - started
            return output
        level = row["rule"].get("level")
        observer = agent_key(row)
        output.update(wazuh_alert_id=row.get("id"), identity=key, observer=observer, manager_utc=at.isoformat(),
                      manager_to_observation_ms=(observed - at).total_seconds() * 1000,
                      wazuh_level=level if type(level) is int and 0 <= level <= 16 else None)
        prioritize(output, None, None, self.policy)
        stage = perf_counter_ns()
        projection = project_alert(row)
        event = projection.event
        route = event.route if event else NETWORK if wazuh_route(row) in (ALERT, "suricata_fast") else None
        output.update(route=route, family=projection.group)
        if (known := self.recent.get(key)) is not None:
            output.update(score_status="duplicate" if known == content else "identity_conflict",
                          reason="same_alert_identity" if known == content else "same_identity_different_payload")
            self.recent.move_to_end(key)
        else:
            self.recent[key] = content
            if len(self.recent) > RECENT:
                self.recent.popitem(last=False)
            self.score(output, projection, row, stage)
        output["latency_ns"]["observe_total"] = perf_counter_ns() - started
        output["manager_to_result_ms"] = (lc.clock(lc.now()) - at).total_seconds() * 1000
        return output

    def score(self, output, projection, raw, feature_start):
        if output["observer"] != self.config["observer"]:
            output.update(score_status="unsupported", reason="outside_frozen_observer")
            return
        values, history_status = self.history.features(projection)
        output["history_status"] = history_status
        routed = (output["route"] == HOST and output["family"] in self.config["families"])
        if not routed:
            output.update(score_status="unsupported", reason="network_local_not_admitted" if output["route"] == NETWORK
                          else "unsupported_host_family_or_envelope")
        elif history_status != "warm":
            output.update(score_status=history_status, reason="no_eligible_warm_history")
        else:
            features = vector(values, HOST, "history")
            output["latency_ns"]["frozen_features"] = perf_counter_ns() - feature_start
            started = perf_counter_ns()
            prioritize(output, (features, True, None), self.model, self.policy)
            output["latency_ns"]["model_and_ecdf_hybrid"] = perf_counter_ns() - started
        if output["latency_ns"]["frozen_features"] is None:
            output["latency_ns"]["frozen_features"] = perf_counter_ns() - feature_start
        started = perf_counter_ns()
        context = self.context.observe(raw)
        if context is not None:
            output["semantic_context"] = asdict(context)
        syscheck = lc.object_value(raw.get("syscheck"))
        if context and context.family == "file_integrity":
            audit = lc.object_value(syscheck.get("audit"))
            user, process = (lc.object_value(audit.get(key)) for key in ("user", "process"))
            output["semantic_context"]["audit_observability"] = {
                "file_actor_observed": bool(user.get("id") is not None or user.get("name")),
                "file_process_observed": bool(process.get("id") is not None or process.get("name")),
            }
        elif context and "ssh_pid" in context.quality:
            output["semantic_context"]["audit_observability"] = {
                "authentication_outcome_observed": context.features.get("authentication_event") is not None,
                "pam_stage_observed": context.features.get("pam_lifecycle") is not None,
                "ssh_session_action_outcome": None,
            }
        output["latency_ns"]["semantic_context"] = perf_counter_ns() - started


def local_inode(info):
    return f"{info.st_dev}:{info.st_ino}:0"


class FileSource:
    """Offline file source matching the Docker collector's read protocol."""

    def __init__(self, path):
        self.path = path.absolute()

    def read(self, cursor, start_mode, limit):
        try:
            with self.path.open("rb") as current:
                info = os.fstat(current.fileno())
                active = local_inode(info)
                if cursor["inode"] and cursor["inode"] != active:
                    for path in self.path.parent.iterdir():
                        try:
                            if not path.is_file() or path.is_symlink() or local_inode(path.stat()) != cursor["inode"]:
                                continue
                            with path.open("rb") as old:
                                return self.sample(old, cursor, start_mode, limit, active, "old")
                        except FileNotFoundError:
                            continue
                    return lc.Read("lost", active, active, info.st_size, 0, b"", str(self.path))
                return self.sample(current, cursor, start_mode, limit, active, "active")
        except FileNotFoundError as error:
            raise lc.SourceUnavailable("local source unavailable; cursor retained") from error

    def sample(self, stream, cursor, start_mode, limit, active, mode):
        stat = os.fstat(stream.fileno())
        size = stat.st_size
        anchor_size = len(bytes.fromhex(cursor["anchor"]))
        if not cursor["inode"] and start_mode == "end":
            start, count = max(0, size - limit), min(size, limit)
        else:
            start = cursor["offset"] - anchor_size if size >= cursor["offset"] else 0
            count = min(size - start, limit + anchor_size)
        stream.seek(start)
        payload = stream.read(count)
        if len(payload) != count:
            raise lc.SourceUnavailable("short local read; cursor retained")
        return lc.Read(mode, local_inode(stat), active, size, start, payload, str(self.path))


class ShadowDockerSource(lc.DockerSource):
    def read(self, cursor, start_mode, limit):
        result = super().read(cursor, start_mode, limit)
        after = self.call(["inspect", "--type", "container", "--format", "{{.Id}} {{.State.StartedAt}}",
                           self.container]).decode("ascii").strip()
        if after != result.origin:
            raise lc.SourceUnavailable("Manager restarted during the read; cursor retained")
        return result


def verify_runtime_directory(path, config):
    model_directory = (REPO / config["artifact_directory"]).resolve()
    protected = (model_directory, model_directory.with_name(model_directory.name + "-analysis"),
                 REPO / "ml/outputs", REPO / "ml/artifacts", REPO.parent / "datasets/local-adaptation")
    check(not any(path.resolve().is_relative_to(item) for item in protected),
          "Use a dedicated runtime directory outside evidence/model paths")


def consume(source, work, binding, processor, limit, cap):
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    check(not work.is_symlink(), "Shadow output must use a private real directory")
    state_path, journal = work / "checkpoint.json", work / "rank-input.jsonl"
    reserved = (state_path, journal, work / "writer.lock", work / "checkpoint.next")
    check(not any(path.is_symlink() for path in reserved), "Unexpected symlink in shadow output")
    with lc.lock(work / "writer.lock"):
        if state_path.exists():
            state = read(state_path)
            check(state["binding"] == binding, "Checkpoint binding differs; use a fresh work directory")
        else:
            check(not journal.exists(), "Journal exists without checkpoint")
            state = {"binding": binding, "cursor": dict(EMPTY), "origin": None, "initialized": False,
                     "output_bytes": 0, "old_eof": None, "successor": None, "continuity_resets": 0,
                     "initial_fragment": False, "statuses": {}, "processor": processor.pack()}
            shadow.save(state_path, state)
        processor.restore(state["processor"])
        read_started = perf_counter_ns()
        content = source.read(state["cursor"], binding["start"], limit)
        read_ms = (perf_counter_ns() - read_started) / 1e6
        observed = lc.clock(lc.now())
        cursor = state["cursor"]
        prefix = bytes.fromhex(cursor["anchor"])
        check(content.mode != "lost", "Source inode unavailable; stop and reconcile the missing range")
        if cursor["inode"]:
            check(content.inode == cursor["inode"] and content.size >= cursor["offset"] and
                  content.start == cursor["offset"] - len(prefix) and content.payload.startswith(prefix),
                  "Source offset or anchor changed; stop and reconcile before starting a fresh epoch")
        if state["origin"] is not None and state["origin"] != content.origin:
            processor.reset_history()
            state["continuity_resets"] += 1
        state["origin"] = content.origin
        mode = "r+b" if journal.exists() else "x+b"
        counts = Counter()
        with journal.open(mode) as stream:
            stream.seek(0, os.SEEK_END)
            check(stream.tell() >= state["output_bytes"], "Committed shadow JSONL is missing or truncated")
            stream.truncate(state["output_bytes"])
            stream.seek(state["output_bytes"])
            if not state["initialized"] and binding["start"] == "end":
                check(content.start + len(content.payload) == content.size, "EOF boundary could not be verified")
                state["initial_fragment"] = bool(content.size and not content.payload.endswith(b"\n"))
                lc.update_cursor(state, content.inode, content.payload, len(content.payload), content.start)
            else:
                begin = len(prefix)
                if state["initial_fragment"]:
                    boundary = content.payload.find(b"\n", begin)
                    begin = len(content.payload) if boundary < 0 else boundary + 1
                    state["initial_fragment"] = boundary < 0
                end = max(begin, content.payload.rfind(b"\n", begin) + 1)
                check(len(content.payload) - end < lc.MAX_LINE, "Oversize uncommitted tail; stop for source inspection")
                pos = begin
                for body in content.payload[begin:end].split(b"\n")[:-1]:
                    line = body + b"\n"
                    check(len(line) <= lc.MAX_LINE, "Oversize alert at cursor")
                    physical = {"inode": content.inode, "start": content.start + pos,
                                "end": content.start + pos + len(line)}
                    result = processor.row(line, observed, physical)
                    encoded = lc.json_bytes(result) + b"\n"
                    check(stream.tell() + len(encoded) <= cap, "Shadow output cap reached; cursor retained")
                    stream.write(encoded)
                    counts[result["score_status"]] += 1
                    pos += len(line)
                lc.update_cursor(state, content.inode, content.payload, end, content.start)

            if content.mode == "old":
                check(state["successor"] in (None, content.active_inode),
                      "Another rotation occurred before old inode drain; reconcile source")
                state["successor"] = content.active_inode
                if content.start + len(content.payload) == content.size:
                    witness = [content.inode, content.size, lc.checksum(content.payload[-lc.ANCHOR:])]
                    if state["old_eof"] == witness:
                        check(state["cursor"]["offset"] == content.size and not state["initial_fragment"],
                              "Rotated inode ended with a partial record; reconcile source")
                        state.update(cursor={"inode": content.active_inode, "offset": 0, "anchor": ""},
                                     old_eof=None, successor=None)
                    else:
                        state["old_eof"] = witness
            else:
                state.update(old_eof=None, successor=None)
            state["initialized"] = True
            state["output_bytes"] = stream.tell()
            stream.flush()
            os.fsync(stream.fileno())
            state["statuses"] = dict(Counter(state["statuses"]) + counts)
            state["processor"] = processor.pack()
            shadow.save(state_path, state)
        return {"consumed": sum(counts.values()), "statuses": dict(counts), "cursor": state["cursor"],
                "pending": (content.size - state["cursor"]["offset"]) if state["cursor"]["inode"] == content.inode else None,
                "source_read_ms": read_ms, "history_epoch": processor.epoch,
                "initial_preexisting_fragment_pending": state["initial_fragment"], "output_bytes": state["output_bytes"]}


def inspect(work, queue_limit=None):
    checkpoint = work / "checkpoint.json"
    state = read(checkpoint)
    journal = work / "rank-input.jsonl"
    size = journal.stat().st_size if journal.exists() else 0
    check(size >= state["output_bytes"], "Committed output is missing")
    out = {"checkpoint": str(checkpoint), "journal": str(journal), "cursor": state["cursor"],
           "statuses": state["statuses"], "rows": state["processor"]["sequence"],
           "continuity_resets": state["continuity_resets"], "initial_preexisting_fragment_pending": state["initial_fragment"],
           "committed_bytes": state["output_bytes"], "uncommitted_bytes": size - state["output_bytes"],
           "behavioral_state_bytes": len(lc.json_bytes(state["processor"]["scopes"])),
           "semantic_state_bytes": len(lc.json_bytes(state["processor"]["semantic"]))}
    check(sum(state["statuses"].values()) == out["rows"], "Checkpoint row count differs")
    if queue_limit is not None:
        out["experimental_hybrid_queue"] = shadow.queue(journal, "hybrid_priority_score", queue_limit, include_abstained=True)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    for name in ("poll", "watch"):
        sub = subs.add_parser(name)
        source = sub.add_mutually_exclusive_group(required=True)
        source.add_argument("--file", type=Path)
        source.add_argument("--docker", action="store_true")
        sub.add_argument("--work", type=Path, required=True)
        sub.add_argument("--start", choices=("beginning", "end"), default="end")
        sub.add_argument("--trust-model", action="store_true")
        sub.add_argument("--output-limit-mib", type=int, help="Override disk cap without changing the checkpoint binding")
    sub = subs.add_parser("status")
    sub.add_argument("--work", type=Path, required=True)
    sub.add_argument("--queue", type=int)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.command == "status":
            print(lc.json_bytes(inspect(args.work, args.queue)).decode())
            return
        cfg = read(CONFIG)
        work = args.work.resolve()
        verify_runtime_directory(work, cfg)
        if args.output_limit_mib is not None:
            check(1 <= args.output_limit_mib <= 4096, "Output limit must be between 1 and 4096 MiB")
        cap = cfg["output_limit_bytes"] if args.output_limit_mib is None else args.output_limit_mib * 2**20
        if args.file:
            check(not args.file.resolve().is_relative_to(work), "Source file must be outside the shadow output directory")
        model, policy = load_bundle(cfg, args.trust_model)
        source = FileSource(args.file) if args.file else ShadowDockerSource(cfg["wazuh_container"], cfg["wazuh_alerts_path"])
        binding = {"schema": SCHEMA, "start": args.start, "config_sha256": lc.file_sha(CONFIG),
                   "adapter_sha256": lc.file_sha(Path(__file__)), "semantic_sha256": lc.file_sha(Path(semantic.__file__)),
                   "source": str(source.path) if args.file else f"docker:{source.container}:{source.source}"}
        processor = Processor(cfg, model, policy)
        while True:
            start, cpu_start = perf_counter_ns(), process_time()
            result = consume(source, work, binding, processor, cfg["read_limit_bytes"], cap)
            result.update(poll_wall_ms=(perf_counter_ns() - start) / 1e6,
                          poll_cpu_ms=1000 * (process_time() - cpu_start),
                          process_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            print(lc.json_bytes(result).decode(), flush=True)
            if args.command == "poll":
                return
            sleep(cfg["interval_seconds"])
    except KeyboardInterrupt:
        print("Shadow stopped. The next start recovers from the committed checkpoint.", file=sys.stderr)
    except (ValueError, KeyError, TypeError, OSError, lc.SourceUnavailable) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

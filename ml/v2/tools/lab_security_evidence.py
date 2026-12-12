"""Join independent sidecar evidence to a published Evaluation acquisition on Ubuntu."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import subprocess

from lab_security_evaluation import ACTOR, CLIENT, SERVER, FIM, MAX_LATE, SCHEMA, SSH_TIMEOUT, lc, validate_run
from lab_workload_evidence import correlate, timeline_rows
from siem_priority.generalized import agent_key, project_alert
from siem_priority.ssh import source_message

DEFAULT_ROOT = Path("/home/vanh/SIEM/datasets/local-adaptation")
OBSERVER = "wazuh-manager/001"
PREAUTH = re.compile(rf"(?:Connection closed by|Disconnected from) authenticating user {ACTOR} "
                     rf"{re.escape(CLIENT)} port (\d+)\b.*\[preauth\]$"
                     rf"|Failed none for {ACTOR} from {re.escape(CLIENT)} port (\d+)\b")


def load(path):
    return lc.decode(path.read_bytes())


def read_sidecar(raw, run, window, runner_start):
    if not raw or len(raw) > 256 * 1024 or not raw.endswith(b"\n"):
        raise ValueError("missing, excessive or incomplete sidecar evidence")
    header, *records = [lc.decode(line) for line in raw.splitlines()]
    acquisition = run["acquisition_id"]
    seed = run["configuration"]["seed"]
    plan = validate_run(run, acquisition, seed)
    anchor = lc.clock(header["runner_anchor_utc"])
    expected_anchor = lc.clock(runner_start["utc"]) - timedelta(seconds=runner_start["activity"]["offset_seconds"])
    if (header["record"] != "plan" or header["plan"] != plan or anchor != expected_anchor
            or not header["approval_reference"].strip()):
        raise ValueError("sidecar plan does not match the published Evaluation")
    clock = window[0]
    for record in (header, *records):
        if ((record["schema"], record["acquisition_id"], record["seed"], record["actor"])
                != (SCHEMA, acquisition, seed, ACTOR)):
            raise ValueError("sidecar evidence belongs to another run")
        at = lc.clock(record["utc"])
        if not clock <= at <= window[1]:
            raise ValueError("sidecar evidence is out of order or outside collector window")
        clock = at
    groups = defaultdict(list)
    for row in records:
        groups[row["scenario_id"]].append(row)
    results = []
    for spec in plan["scenarios"]:
        sequence = groups.pop(spec["scenario_id"], [])
        if not sequence:
            results.append(spec | {"acquisition_id": acquisition, "seed": seed, "actor": ACTOR,
                                   "execution_status": "missing"})
            continue
        if any(any(row[k] != v for k, v in spec.items()) for row in sequence):
            raise ValueError("mismatched sidecar scenario metadata")
        kinds = [row["record"] for row in sequence]
        if kinds == ["skipped"]:
            results.append(sequence[0] | {"execution_status": "skipped"})
            continue
        if kinds not in (["start"], ["start", "finish"]):
            raise ValueError("invalid or repeated sidecar scenario records")
        start = lc.clock(sequence[0]["utc"])
        due = anchor + timedelta(seconds=spec["offset_seconds"])
        if not -0.5 <= (start - due).total_seconds() <= MAX_LATE:
            raise ValueError("sidecar scenario ran outside its locked slot")
        if kinds == ["start"]:
            results.append(sequence[0] | {"execution_status": "incomplete"})
            continue
        finish = sequence[1]
        stop = lc.clock(finish["utc"])
        if stop > due + timedelta(seconds=MAX_LATE + SSH_TIMEOUT + 3):
            raise ValueError("sidecar scenario exceeded its locked slot")
        server = finish.get("server_evidence")
        if server:
            connection = server["ssh_connection"]
            if ((server["acquisition_id"], server["scenario_id"], server["actor"], server["seed"],
                 connection["client"], connection["server"], connection["server_port"])
                    != (acquisition, spec["scenario_id"], ACTOR, seed, CLIENT, SERVER, 22)):
                raise ValueError("invalid fixture source or connection")
            began = lc.clock(server["ubuntu_started_utc"])
            ended = lc.clock(server["ubuntu_finished_utc"])
            skew = timedelta(seconds=2)
            if not start - skew <= began <= ended <= stop + skew:
                raise ValueError("fixture clock is outside the client execution window")
            if spec["family"] == "file_integrity":
                path = FIM / f"sec-eval-{acquisition}-{spec['scenario_id']}.txt"
                stages = server["fim_stages"]
                times = [lc.clock(stage["utc"]) for stage in stages]
                if (server["path"] != str(path) or [(s["purpose"], s["operation"]) for s in stages] != [
                        ("baseline", "create"), ("scenario_change", "modify"), ("restore", "modify"), ("cleanup", "delete")]
                        or times != sorted(times) or not all(began <= at <= ended for at in times)
                        or not all(lc.HASH.fullmatch(s["sha256"]) for s in stages[:3])
                        or stages[0]["sha256"] != stages[2]["sha256"] or stages[0]["sha256"] == stages[1]["sha256"]
                        or server["cleanup_unlinked_owned_inode"] is not True):
                    raise ValueError("invalid canary evidence")
        results.append(finish | {"started_utc": sequence[0]["utc"], "finished_utc": finish["utc"],
                                 "execution_status": "finished"})
    if groups:
        raise ValueError("unknown sidecar scenario")
    return header, results


def read_ssh_journal(case):
    if case["execution_status"] != "finished":
        return {"status": "no_completed_scenario", "entries": []}
    start = lc.clock(case["started_utc"]) - timedelta(seconds=2)
    finish = lc.clock(case["finished_utc"]) + timedelta(seconds=2)
    journal = subprocess.run(["journalctl", "--utc", "--no-pager", "-q", "-o", "json",
                              "-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth",
                              "--since", start.isoformat(sep=" ", timespec="microseconds"),
                              "--until", finish.isoformat(sep=" ", timespec="microseconds")],
                             capture_output=True, check=True, timeout=10)
    selected = []
    if case["scenario_id"] == "auth-policy":
        for line in journal.stdout.splitlines():
            row = lc.decode(line)
            body = row.get("MESSAGE", "")
            match = PREAUTH.match(body)
            pid = row.get("SYSLOG_PID") or row.get("_PID")
            if match and pid is not None and str(pid).isdecimal():
                selected.append((row, int(pid), int(match[1] or match[2])))
        connections = {(pid, port) for _, pid, port in selected}
        status = ("unique_preauth_session" if len(connections) == 1 else
                  "ambiguous_preauth_sessions" if connections else "no_preauth_session_in_journal")
    else:
        connection = case.get("server_evidence", {}).get("ssh_connection")
        if not connection:
            return {"status": "no_fixture_connection_witness", "entries": []}
        port = connection["client_port"]
        accepted = re.compile(rf"^Accepted \S+ for {ACTOR} from {re.escape(CLIENT)} port {port}\b")
        rows = [lc.decode(line) for line in journal.stdout.splitlines()]
        pids = {row.get("SYSLOG_PID") or row.get("_PID") for row in rows if accepted.search(row.get("MESSAGE", ""))}
        selected = [(row, int(pid), port) for row in rows
                    if (pid := row.get("SYSLOG_PID") or row.get("_PID")) in pids and str(pid).isdecimal()]
        status = "tuple_matched_journal" if selected else "no_tuple_matched_journal"
    return {"status": status, "entries": [
        {"utc": datetime.fromtimestamp(int(row["__REALTIME_TIMESTAMP"]) / 1_000_000, timezone.utc).isoformat(),
         "pid": pid, "client_port": port, "body": row["MESSAGE"]} for row, pid, port in selected]}


def purpose_for_fim(alert, rule_id, server):
    if rule_id == "554":
        return "baseline"
    if rule_id == "553":
        return "cleanup"
    syscheck = alert.get("syscheck", {})
    stages = server.get("fim_stages", [])
    for previous, current in zip(stages, stages[1:]):
        if (current["operation"] == "modify" and syscheck.get("sha256_before") == previous.get("sha256")
                and syscheck.get("sha256_after") == current["sha256"]):
            return current["purpose"]
    return "modify_stage_unresolved"


def correspond(alertfile, base_links, cases):
    pairs, case_by_id = [], {}
    for index, case in enumerate(cases, 1):
        case_by_id[index] = case
        if case["execution_status"] != "finished" or not case.get("server_evidence"):
            continue
        item = {"id": index, "kind": case["family"]}
        pairs.append((
            {"activity": item, "utc": case["started_utc"]},
            {"activity": item, "utc": case["finished_utc"], "outcome": case["server_evidence"] | {"status": "ok"}},
        ))
    matched = correlate(alertfile, pairs, CLIENT, ACTOR)
    by_line = defaultdict(list)
    for index, action in matched["activities"].items():
        for match in action["matches"]:
            by_line[match["alert_line"]].append((case_by_id[index], match["method"]))
    auth_case = next(c for c in cases if c["scenario_id"] == "auth-policy")
    journal = auth_case["server_journal"]
    deny_sources = {(s["pid"], s["body"]) for s in journal["entries"]} if (
        journal["status"] == "unique_preauth_session" and auth_case.get("actual_outcome") == "denied_without_credentials") else set()
    base_lines = {match["alert_line"] for action in base_links["activities"].values() for match in action["matches"]}
    conflicts = []
    for case in cases:
        case["manager_alerts"] = []
    with alertfile.open("rb") as stream:
        for ordinal, raw in enumerate(stream, 1):
            doc, at = lc.alert(raw)
            if agent_key(doc) != OBSERVER:
                continue
            candidates = by_line[ordinal]
            source = source_message(doc.get("full_log"))
            if source and (source.pid, source.body) in deny_sources:
                before = lc.clock(auth_case["started_utc"]) - timedelta(seconds=2)
                after = lc.clock(auth_case["finished_utc"]) + timedelta(seconds=20)
                if before <= at <= after:
                    candidates.append((auth_case, "unique_preauth_journal_pid_and_exact_message"))
            if not candidates:
                continue
            if len(candidates) != 1 or ordinal in base_lines:
                conflicts.append({"line": ordinal, "sidecar_scenarios": [c["scenario_id"] for c, _ in candidates],
                                  "also_matched_runner": ordinal in base_lines, "manager_alert_id": doc.get("id")})
                continue
            case, method = candidates[0]
            group = project_alert(doc).group
            match = {"line": ordinal, "manager_alert_id": doc.get("id"), "alert_id": lc.alert_identity(doc, at)[0],
                     "manager_utc": at.isoformat(), "rule_id": str(doc["rule"]["id"]),
                     "projected_family": group, "method": method, "scenario_family_match": group == case["family"]}
            if method == "fim_path_rule_and_window":
                match["fim_stage_purpose"] = purpose_for_fim(doc, match["rule_id"], case["server_evidence"])
            case["manager_alerts"].append(match)
    return conflicts


def analyze(root, acquisition, evidence):
    path = root / "acquisitions" / acquisition
    meta, _, _ = lc.validate_published(path)
    decl = meta["declaration"]
    if decl["intended_split"] != "evaluation" or decl["role"] != "evaluation":
        raise ValueError("sidecar correspondence requires a published Evaluation acquisition")
    work = root / "manifests" / f"{acquisition}.workload"
    run, status, receipt = (load(work / name) for name in ("run.json", "run_status.json", "receipt.json"))
    timeline = (work / "activity.jsonl").read_bytes().decode("utf-8")
    frame = lc.checksum(lc.json_bytes({"run": run, "summary": status, "timeline": timeline}))
    manifest_sha = lc.file_sha(path / "SHA256SUMS")
    if (status["status"] != "completed" or receipt["acquisition_id"] != acquisition
            or receipt["frame_sha256"] != frame or receipt["acquisition_manifest_sha256"] != manifest_sha
            or receipt["activity_timeline_sha256"] != lc.checksum(timeline.encode())
            or run["configuration_sha256"] not in decl["scenario"] or run["independence_group"] != decl["independence_group"]):
        raise ValueError("completed runner evidence is missing or changed")
    pairs = timeline_rows(run, timeline)
    if len(pairs) != len(run["plan"]["activities"]) or any(finish is None for _, finish in pairs):
        raise ValueError("published runner timeline is incomplete")
    window = lc.clock(meta["start_utc"]), lc.clock(meta["end_utc"])
    raw = evidence.read_bytes()
    header, cases = read_sidecar(raw, run, window, pairs[0][0])
    for case in cases:
        try:
            case["server_journal"] = read_ssh_journal(case)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            case["server_journal"] = {"status": "journal_unavailable", "error": str(error), "entries": []}
    alertfile = path / "alerts.jsonl"
    base_links = correlate(alertfile, pairs, CLIENT, ACTOR)
    conflicts = correspond(alertfile, base_links, cases)
    counts = defaultdict(Counter)
    for case in cases:
        family_counts = counts[case["family"]]
        family_counts["scenarios"] += 1
        family_counts["observed_expected_outcomes"] += case.get("actual_outcome") == case["expected_outcome"]
        actual = [match for match in case["manager_alerts"] if match["scenario_family_match"]]
        family_counts["matched_alerts_in_scenario_family"] += len(actual)
        family_counts["scenarios_with_alert_in_family"] += bool(actual)
    return {"acquisition_id": acquisition, "seed": header["seed"], "approval_reference": header["approval_reference"],
            "sidecar_timeline_sha256": lc.checksum(raw), "acquisition_manifest_sha256": manifest_sha,
            "runner_frame_sha256": frame, "scenario_evidence": cases, "correspondence_conflicts": conflicts,
            "evidence_counts": counts, "ranking_readiness": "requires independent analyst review; counts are technical evidence"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--acquisition", type=lc.name_token, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        lc.write_doc(args.output, analyze(args.root, args.acquisition, args.evidence))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

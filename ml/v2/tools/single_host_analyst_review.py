"""Review Agent 001 evidence offline and lock completed judgments for ranking validation."""

import argparse
import csv
import json
from pathlib import Path
import re

from single_host_review_session import (
    ReviewPacket, check_packet, finish, grade_support, load, read_state, review, state_lock, write_json,
)


FIELDS = (
    "alert_id", "acquisition", "alert_line", "family", "manager_timestamp", "rule_id", "description",
    "ssh_pid", "fim_path", "workload_activity", "security_context", "grade", "reviewer", "evidence",
)
EDITABLE = ("grade", "reviewer", "evidence")
SSHD_PID = re.compile(r"\bsshd\[(\d+)\]")


def cell(value):
    text = str(value or "")
    if text and (text[0] in "\t\r\n" or text.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + text
    return text


def evidence_rows(packet, cohort):
    supplemental = load(packet / "ssh-preauth-corroboration.json")["matches"]
    for acquisition in sorted({entry["acq"] for entry in cohort["alerts"].values()}):
        if acquisition != Path(acquisition).name or acquisition in {".", ".."}:
            raise ValueError("invalid cohort acquisition path")
        folder = packet / acquisition
        raw_alerts = (folder / "alerts.jsonl").read_bytes().splitlines()
        workload_links = {}
        for activity in load(folder / "correspondence.json")["activities"].values():
            item = activity["activity"]
            for match in activity["matches"]:
                workload_links.setdefault(match["alert_line"], []).append(f"{item['id']} {item['kind']}/{item['variant']}")
        security_links = {}
        for scenario in load(folder / "security-correspondence.json")["scenario_evidence"]:
            for match in scenario["manager_alerts"]:
                purpose = match.get("fim_stage_purpose")
                context = scenario["scenario_id"] + (f" / {purpose}" if purpose else "")
                security_links.setdefault(match["line"], []).append(context)
        for match in supplemental:
            if match["acquisition"] == acquisition:
                security_links.setdefault(match["line"], []).append(f"{match['scenario_id']} / supplemental SSH evidence")
        indexed = sorted(((entry["line"], key, entry["family"]) for key, entry in cohort["alerts"].items()
                          if entry["acq"] == acquisition))
        for ordinal, key, family in indexed:
            if not 1 <= ordinal <= len(raw_alerts):
                raise ValueError(f"invalid Manager alert line for {key}")
            alert = json.loads(raw_alerts[ordinal - 1])
            pid = SSHD_PID.search(alert.get("full_log") or "")
            yield {
                "alert_id": key, "acquisition": acquisition, "alert_line": ordinal, "family": family,
                "manager_timestamp": cell(alert["timestamp"]), "rule_id": cell(alert["rule"]["id"]),
                "description": cell(alert["rule"]["description"]), "ssh_pid": pid[1] if pid else "",
                "fim_path": cell((alert.get("syscheck") or {}).get("path")),
                "workload_activity": cell(" | ".join(workload_links.get(ordinal, []))),
                "security_context": cell(" | ".join(security_links.get(ordinal, []))),
            }


def export(packet, cohort, output):
    rows = list(evidence_rows(packet, cohort))
    with output.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def finalize(cohort, template, output, rubric):
    labels, seen = {}, set()
    with template.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != FIELDS:
            raise ValueError("CSV columns must match the review template")
        for row in reader:
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"invalid CSV record at line {reader.line_num}")
            key = row["alert_id"]
            entry = cohort["alerts"].get(key)
            if key in seen or entry is None:
                raise ValueError(f"duplicate or unknown alert ID on CSV line {reader.line_num}")
            seen.add(key)
            if (row["acquisition"], row["alert_line"], row["family"]) != (entry["acq"], str(entry["line"]), entry["family"]):
                raise ValueError(f"cohort reference changed on CSV line {reader.line_num}")
            grade, reviewer, evidence = (row[field].strip() for field in EDITABLE)
            if grade in {"0", "1", "2"} and reviewer and evidence:
                labels[key] = {"grade": int(grade), "reviewer": reviewer, "evidence": evidence}
    incomplete = len(cohort["alerts"]) - len(labels)
    if incomplete:
        raise ValueError(f"{incomplete} alerts lack a valid grade, reviewer, or evidence. Complete the review before finalizing.")
    finish(cohort, labels, output, rubric)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    commands = {name: sub.add_parser(name) for name in ("export", "review", "stats", "finalize", "verify")}
    for command in commands.values():
        command.add_argument("--packet", type=Path, required=True)
    commands["export"].add_argument("--output", type=Path, required=True)
    commands["review"].add_argument("--reviewer", required=True)
    commands["review"].add_argument("--state", type=Path, required=True)
    commands["stats"].add_argument("--state", type=Path)
    commands["stats"].add_argument("--output", type=Path)
    commands["finalize"].add_argument("--rubric", required=True)
    commands["finalize"].add_argument("--output", type=Path, required=True)
    source = commands["finalize"].add_mutually_exclusive_group(required=True)
    source.add_argument("--csv", type=Path)
    source.add_argument("--state", type=Path)
    commands["verify"].add_argument("--locked", type=Path, required=True)
    args = parser.parse_args()
    try:
        packet = args.packet.resolve()
        for destination in (getattr(args, "output", None), getattr(args, "state", None)):
            if destination and destination.resolve().is_relative_to(packet):
                raise ValueError("Lưu tiến độ và kết quả bên ngoài blind packet")
        if args.command != "export":
            check_packet(packet)
        cohort = load(packet / "review-cohort.json")
        if args.command == "export":
            export(packet, cohort, args.output)
        elif args.command == "review":
            review(ReviewPacket(packet, cohort), args.state, cohort, args.reviewer)
        elif args.command == "stats":
            state = read_state(args.state, cohort) if args.state else {"labels": {}, "deferred": {}}
            stats = ReviewPacket(packet, cohort).statistics(state["labels"], state["deferred"])
            stats["evaluation_sha256"] = cohort["evaluation_sha256"]
            if args.output:
                write_json(args.output, stats, final=True)
            else:
                print(json.dumps(stats, indent=2, ensure_ascii=False))
        elif args.command == "verify":
            if args.locked.stat().st_mode & 0o222:
                raise ValueError("Review JSON chưa ở chế độ chỉ đọc. Khóa review sau khi analyst chốt.")
            print(json.dumps(grade_support(cohort, load(args.locked)), indent=2))
        elif args.csv:
            finalize(cohort, args.csv, args.output, args.rubric)
        else:
            with state_lock(args.state):
                state = read_state(args.state, cohort)
                finish(cohort, state["labels"], args.output, args.rubric)
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

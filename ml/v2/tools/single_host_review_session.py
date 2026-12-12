"""Evidence navigation and durable decisions for the Agent 001 blind review."""

from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile


SSH = re.compile(r"(?P<host>\S+) sshd\[(?P<pid>\d+)\]: (?P<body>.*)")
PORT = re.compile(r"\bport (\d+)\b")
KINDS = ("scenario", "fim", "ssh", "workload", "unlinked")
STATE_VERSION = 1


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Khóa JSON bị lặp: {key}")
        result[key] = value
    return result


def load(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique_object)


def check_packet(packet):
    pinned = set()
    for line in (packet / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        path = (packet / name).resolve()
        if (not path.is_relative_to(packet) or path in pinned or not re.fullmatch(r"[a-f0-9]{64}", digest)):
            raise ValueError(f"Mục checksum không hợp lệ: {name}")
        pinned.add(path)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Checksum blind packet không khớp: {name}")
    if pinned != {file.resolve() for file in packet.rglob("*") if file.is_file()} - {packet / "SHA256SUMS"}:
        raise ValueError("Danh mục file trong blind packet không khớp SHA256SUMS")


def json_lines(path):
    return [json.loads(line, object_pairs_hook=unique_object) for line in path.read_bytes().splitlines()]


def text(text_value):
    # Keep terminal control characters from raw logs from acting on the analyst's terminal.
    return "".join(c if c.isprintable() or c in "\n\t" else f"\\x{ord(c):02x}" for c in str(text_value))


class ReviewPacket:
    def __init__(self, path, cohort):
        self.path = path
        self.cases = {}
        self.raw = {}
        self.journals = {}
        self.approvals = {}
        self.unmatched = []
        self.formally_unmatched = 0
        self.groups = defaultdict(list)
        self.group_detail = {}
        supplemental = defaultdict(list)
        for match in load(path / "ssh-preauth-corroboration.json")["matches"]:
            supplemental[match["acquisition"]].append(match)

        by_run = defaultdict(dict)
        for alert_id, entry in cohort["alerts"].items():
            acquisition, ordinal = entry["acq"], entry["line"]
            if acquisition != Path(acquisition).name or acquisition in (".", ".."):
                raise ValueError("Tên acquisition không hợp lệ")
            if type(ordinal) is not int or ordinal < 1 or ordinal in by_run[acquisition]:
                raise ValueError(f"Dòng Manager lặp hoặc không hợp lệ: {acquisition}:{ordinal}")
            by_run[acquisition][ordinal] = alert_id

        for acquisition, lines in sorted(by_run.items()):
            self.index_acquisition(acquisition, lines, supplemental[acquisition], cohort["alerts"])
        self.group_order = sorted(self.groups, key=lambda group: (
            group[1], self.cases[self.groups[group][0]]["line"], KINDS.index(group[0]), group[2]
        ))
        self.group_number = {group: number for number, group in enumerate(self.group_order, 1)}
        self.order = [key for group in self.group_order for key in self.groups[group] if self.cases[key]["primary"] == group]
        self.number = {key: number for number, key in enumerate(self.order, 1)}

    def index_acquisition(self, acq, lines, supplemental, entries):
        path = self.path / acq
        raw = self.raw[acq] = json_lines(path / "alerts.jsonl")
        if max(lines) > len(raw):
            raise ValueError(f"Dòng Manager nằm ngoài file: {acq}")
        journal_path = path / "ssh-journal.txt"
        self.journals[acq] = []
        for ordinal, line in enumerate(journal_path.read_text().splitlines(), 1):
            if match := SSH.search(line):
                at = datetime.fromisoformat(line.split(" ", 1)[0])
                self.journals[acq].append((ordinal, at, match["host"], match["pid"], match["body"], line))
        fields = load(path / "security-correspondence.json")
        approval_name = Path(fields["approval_reference"]).name
        self.approvals[acq] = (approval_name, (path / approval_name).read_text())
        associations = defaultdict(list)
        timelines = defaultdict(list)
        for record in json_lines(path / "activity.jsonl"):
            timelines[str(record["activity"]["id"])].append(record)
        for item in load(path / "correspondence.json")["activities"].values():
            ref = str(item["activity"]["id"])
            group = ("workload", acq, ref)
            self.group_detail[group] = {"correspondence": item, "timeline": timelines[ref]}
            for match in item["matches"]:
                associations[match["alert_line"]].append((group, match["method"]))

        scenarios = {}
        for item in fields["scenario_evidence"]:
            ref = item["scenario_id"]
            group = scenarios[ref] = ("scenario", acq, ref)
            self.group_detail[group] = item
            for match in item["manager_alerts"]:
                associations[match["line"]].append((group, match["method"]))
        self.formally_unmatched += len(raw) - len(associations)
        for match in supplemental:
            if lines.get(match["line"]) != match["alert_id"]:
                raise ValueError(f"SSH evidence và cohort khác ID: {acq}:{match['line']}")
            group = scenarios[match["scenario_id"]]
            self.group_detail[group] = self.group_detail[group] | {"supplemental_ssh": match}
            associations[match["line"]].append((group, "supplemental_manager_journal_match"))

        for ordinal, alert in enumerate(raw, 1):
            if ordinal not in associations:
                self.unmatched.append({"acquisition": acq, "line": ordinal, "timestamp": alert["timestamp"],
                                       "rule_id": alert["rule"]["id"], "description": alert["rule"]["description"],
                                       "cohort_alert_id": lines.get(ordinal)})

        for ordinal, alert_id in sorted(lines.items()):
            alert = raw[ordinal - 1]
            matched = associations[ordinal]
            groups = {group for group, _ in matched}
            path_value = (alert.get("syscheck") or {}).get("path")
            for group, method in matched:
                if path_value and method == "fim_path_rule_and_window":
                    # The linked action separates distinct lifecycles even for a reused path.
                    fim = ("fim", acq, f"{group[0]}:{group[2]}:{path_value}")
                    groups.add(fim)
                    self.group_detail[fim] = {"path": path_value, "source": group}
            ssh = SSH.search(alert.get("full_log") or "")
            if ssh:
                groups.add(("ssh", acq, f"{ssh['host']}/{ssh['pid']}"))
            if not groups:
                groups.add(("unlinked", acq, str(ordinal)))
            ordered = sorted(groups, key=lambda group: (KINDS.index(group[0]), group[2]))
            self.cases[alert_id] = entries[alert_id] | {"primary": ordered[0], "groups": ordered,
                                                      "matches": matched, "alert": alert}
            for group in ordered:
                self.groups[group].append(alert_id)

    def statistics(self, labels, deferred=()):
        def counts(keys):
            return {"alerts": len(keys), "reviewed": sum(key in labels for key in keys),
                    "pending": sum(key not in labels for key in keys),
                    "deferred": sum(key in deferred for key in keys)}

        groups = []
        for group in self.group_order:
            keys = self.groups[group]
            groups.append({"number": self.group_number[group], "kind": group[0], "acquisition": group[1],
                           "reference": group[2], **counts(keys),
                           "primary_alerts": sum(self.cases[key]["primary"] == group for key in keys),
                           "alert_ids": keys})
        return counts(self.order) | {
            "by_group_kind": {kind: sum(group[0] == kind for group in self.group_order) for kind in KINDS},
            "group_memberships": {kind: sum(group["alerts"] for group in groups if group["kind"] == kind)
                                  for kind in KINDS},
            "primary_alerts": {kind: sum(group["primary_alerts"] for group in groups if group["kind"] == kind)
                               for kind in KINDS},
            "manager_alerts_without_formal_links": self.formally_unmatched,
            "manager_alerts_without_workload_or_scenario_links": self.unmatched,
            "groups": groups,
        }

    def context(self, key):
        entry = self.cases[key]
        acq = entry["acq"]
        approval_name, approval = self.approvals[acq]
        print(f"{acq}/{approval_name}\n{text(approval)}")
        for group, method in entry["matches"]:
            source = "security-correspondence.json" if group[0] == "scenario" else "activity.jsonl"
            print(f"{acq}/{source} · {text(group[2])} · {text(method)}")
            print(json.dumps(self.group_detail[group], ensure_ascii=True, indent=2))
        ssh_groups = [group for group in entry["groups"] if group[0] == "ssh"]
        if not entry["matches"]:
            print("Workload/scenario: chưa có correspondence cho alert này.")
        self.journal(key, ssh_groups)
        self.history(key)

    def journal(self, key, ssh_groups=None):
        entry = self.cases[key]
        acq = entry["acq"]
        at = datetime.fromisoformat(entry["alert"]["timestamp"])
        if ssh_groups is None:
            ssh_groups = [group for group in entry["groups"] if group[0] == "ssh"]
        journal = self.journals[acq]
        scoped = {tuple(group[2].rsplit("/", 1)) for group in ssh_groups}
        ports = set()
        for group, _ in entry["matches"]:
            detail = self.group_detail[group]
            if group[0] == "scenario":
                outcomes = [detail.get("server_evidence") or {}]
            else:
                outcomes = [record.get("outcome", {}) for record in detail["timeline"]]
            ports.update(str(conn["client_port"]) for outcome in outcomes
                         if (conn := outcome.get("ssh_connection")) and "client_port" in conn)
        for _, moment, host, pid, body, _ in journal:
            if (host, pid) in scoped and abs((moment - at).total_seconds()) <= 30:
                ports.update(PORT.findall(body))
        print(f"{acq}/ssh-journal.txt · PID/port hoặc ngữ cảnh ±10 giây đối với alert chưa có PID/port")
        shown = 0
        for ordinal, moment, host, pid, body, line in journal:
            gap = abs((moment - at).total_seconds())
            if (host, pid) in scoped or (gap <= 30 and ports.intersection(PORT.findall(body))):
                print(f"#{ordinal} {text(line)}")
                shown += 1
            elif not scoped and not ports and gap <= 10:
                print(f"#{ordinal} [gần thời điểm] {text(line)}")
                shown += 1
        if not shown:
            print("Không có dòng SSH phù hợp trong packet.")

    def history(self, key):
        entry = self.cases[key]
        ordinal, acq = entry["line"], entry["acq"]
        print(f"{acq}/alerts.jsonl · ngữ cảnh ±5 dòng theo thứ tự thu")
        for index, alert in enumerate(self.raw[acq][max(0, ordinal - 6):ordinal + 5], max(1, ordinal - 5)):
            marker = ">" if index == ordinal else " "
            print(f"{marker} #{index} {text(alert['timestamp'])} rule {text(alert['rule']['id'])} "
                  f"{text(alert['rule']['description'])}")


def check_labels(cohort, labels, *, complete):
    if not isinstance(labels, dict) or set(labels) - set(cohort["alerts"]):
        raise ValueError("Review chứa alert ID ngoài cohort")
    for key, item in labels.items():
        if (not isinstance(item, dict) or set(item) != {"grade", "reviewer", "evidence"}
                or type(item["grade"]) is not int or item["grade"] not in (0, 1, 2)
                or not all(isinstance(item[field], str) and item[field].strip() for field in ("reviewer", "evidence"))):
            raise ValueError(f"Quyết định không hợp lệ: {key}")
    if complete and len(labels) != len(cohort["alerts"]):
        raise ValueError(f"Còn {len(cohort['alerts']) - len(labels)} alert chưa chốt")


def read_state(path, cohort):
    if not path.exists():
        return {"version": STATE_VERSION, "evaluation_sha256": cohort["evaluation_sha256"],
                "labels": {}, "deferred": {}, "cursor": None}
    state = load(path)
    if state["version"] != STATE_VERSION or state["evaluation_sha256"] != cohort["evaluation_sha256"]:
        raise ValueError("Tệp tiến độ không thuộc cohort này")
    check_labels(cohort, state["labels"], complete=False)
    if (set(state["deferred"]) - set(cohort["alerts"]) or state["labels"].keys() & state["deferred"].keys()
            or (state["cursor"] is not None and state["cursor"] not in cohort["alerts"])):
        raise ValueError("Tệp tiến độ chứa alert ID không hợp lệ")
    return state


@contextmanager
def state_lock(state_path):
    lock_path = state_path.with_name(state_path.name + ".lock")
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600), "r+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Tệp tiến độ đang được mở trong phiên khác") from None
        yield


def write_json(path, value, *, final=False):
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            json.dump(value, stream, indent=2, sort_keys=True, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            if final:
                temp.chmod(0o400)
                os.link(temp, path)  # A second finalization cannot overwrite the locked result.
            else:
                os.replace(temp, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temp.unlink(missing_ok=True)


def finish(cohort, labels, output, rubric):
    check_labels(cohort, labels, complete=True)
    if not rubric.strip():
        raise ValueError("Cần tên hoặc phiên bản rubric")
    write_json(output, {"evaluation_sha256": cohort["evaluation_sha256"], "blind_review": True,
                        "rubric": rubric.strip(), "labels": labels}, final=True)


def grade_support(cohort, locked):
    if (locked["evaluation_sha256"] != cohort["evaluation_sha256"] or locked["blind_review"] is not True
            or not isinstance(locked["rubric"], str) or not locked["rubric"].strip()):
        raise ValueError("Review đã khóa không thuộc cohort hoặc thiếu rubric")
    labels = locked["labels"]
    check_labels(cohort, labels, complete=True)

    def counts(keys):
        grades = Counter(labels[key]["grade"] for key in keys)
        return {"total": sum(grades.values()), "relevant": grades[1] + grades[2], "nonrelevant": grades[0],
                "grades": {grade: grades[grade] for grade in (0, 1, 2)}}

    by_family, by_acquisition = defaultdict(list), defaultdict(list)
    for key, entry in cohort["alerts"].items():
        by_family[entry["family"]].append(key)
        by_acquisition[entry["acq"]].append(key)
    return {"all": counts(labels), "by_family": {name: counts(keys) for name, keys in sorted(by_family.items())},
            "by_acquisition": {name: counts(keys) for name, keys in sorted(by_acquisition.items())}}


HELP = """n: alert chưa chốt tiếp theo | p: alert trước | open <số hoặc ID>: mở alert
groups [ssh|fim|scenario|workload|unlinked]: danh sách nhóm
group [số nhóm]: các alert thuộc nhóm | jump <số nhóm>: mở alert chưa chốt đầu nhóm
raw: raw alert | history: lịch sử Manager | line <số dòng>: raw Manager theo dòng | journal: SSH journal
context: approval, workload, security scenario, FIM và lịch sử liên quan
unlinked: sự kiện Manager chưa có link workload hoặc scenario
d: nhập và xác nhận grade riêng | defer: ghi chú và để chưa chốt | reopen: mở lại quyết định | status: tiến độ
help: lệnh | q: thoát và giữ tiến độ
"""


def review(packet, state_path, cohort, reviewer):
    if not reviewer.strip():
        raise ValueError("Cần định danh reviewer thực tế")
    with state_lock(state_path):
        state = read_state(state_path, cohort)
        labels, deferred = state["labels"], state["deferred"]
        cursor = state["cursor"] or next((key for key in packet.order if key not in labels), packet.order[0])
        print(HELP)
        while True:
            previous = cursor
            changed = False
            entry = packet.cases[previous]
            state["cursor"] = previous
            current_groups = ", ".join(f"{group[0]} #{packet.group_number[group]}" for group in entry["groups"])
            status = "đã chốt" if cursor in labels else "hoãn" if cursor in deferred else "chưa chốt"
            raw = entry["alert"]
            print(f"\n[{packet.number[cursor]}/{len(packet.order)} · {status}] {text(entry['acq'])}:{entry['line']}")
            print(f"{text(raw['timestamp'])} · {text(entry['family'])} · rule {text(raw['rule']['id'])} "
                  f"{text(raw['rule']['description'])}")
            print(f"ID {text(cursor)} · {current_groups}")
            if cursor in labels:
                decision = labels[cursor]
                print(f"Đã lưu grade {decision['grade']} · {text(decision['reviewer'])}\n{text(decision['evidence'])}")
            elif deferred.get(cursor):
                print(f"Ghi chú đang mở: {text(deferred[cursor])}")
            try:
                command, _, arg = input("review> ").strip().partition(" ")
                arg = arg.strip()
                if command in ("q", "quit", "exit"):
                    write_json(state_path, state)
                    return
                if command in ("help", "?"):
                    print(HELP)
                elif command == "raw":
                    print(json.dumps(raw, ensure_ascii=True, indent=2))
                elif command == "history":
                    packet.history(cursor)
                elif command == "line":
                    capture = packet.raw[entry["acq"]]
                    if not arg.isdecimal() or not 1 <= int(arg) <= len(capture):
                        raise ValueError("Số dòng Manager không hợp lệ")
                    print(json.dumps(capture[int(arg) - 1], ensure_ascii=True, indent=2))
                elif command == "journal":
                    packet.journal(cursor)
                elif command == "context":
                    packet.context(cursor)
                elif command == "unlinked":
                    for item in packet.unmatched:
                        use = "trong cohort" if item["cohort_alert_id"] else "chỉ dùng làm ngữ cảnh"
                        print(f"{text(item['acquisition'])}:{item['line']} {text(item['timestamp'])} · "
                              f"rule {text(item['rule_id'])} {text(item['description'])} · {use}")
                elif command == "status":
                    print(f"Đã chốt {len(labels)}/{len(packet.order)} · chưa chốt {len(packet.order) - len(labels)} "
                          f"(hoãn {len(deferred)})")
                elif command == "groups":
                    if arg and arg not in KINDS:
                        raise ValueError("Loại nhóm không hợp lệ")
                    for group in packet.group_order:
                        if not arg or group[0] == arg:
                            keys = packet.groups[group]
                            pending = sum(key not in labels for key in keys)
                            print(f"#{packet.group_number[group]} {group[0]} {text(group[1])} "
                                  f"{text(group[2])} · {len(keys)} alert, {pending} chưa chốt")
                elif command in ("group", "jump"):
                    group = group_at(packet, arg) if arg or command == "jump" else entry["primary"]
                    keys = packet.groups[group]
                    if command == "jump":
                        cursor = next((key for key in keys if key not in labels), keys[0])
                    else:
                        for key in keys:
                            linked = packet.cases[key]
                            item = linked["alert"]
                            print(f"#{packet.number[key]} line {linked['line']} {text(item['timestamp'])} · "
                                  f"{'đã chốt' if key in labels else 'chưa chốt'} · {text(item['rule']['description'])}")
                elif command == "open":
                    if arg in packet.number:
                        cursor = arg
                    elif arg.isdecimal() and 1 <= int(arg) <= len(packet.order):
                        cursor = packet.order[int(arg) - 1]
                    else:
                        raise ValueError("Số hoặc alert ID không hợp lệ")
                elif command in ("n", "p"):
                    cursor = move(packet, cursor, labels, command)
                elif command == "defer":
                    if cursor in labels:
                        raise ValueError("Alert đã chốt. Dùng reopen để đưa về chưa chốt.")
                    deferred[cursor] = input("Ghi chú evidence còn thiếu (có thể để trống): ").strip()
                    changed = True
                    cursor = move(packet, cursor, labels, "n")
                elif command == "reopen":
                    if cursor in labels and input("Bỏ quyết định của alert này? Gõ yes: ").strip() == "yes":
                        del labels[cursor]
                        changed = True
                elif command == "d":
                    decision = ask_decision(reviewer)
                    if decision is not None:
                        labels[cursor] = decision
                        deferred.pop(cursor, None)
                        changed = True
                        cursor = move(packet, cursor, labels, "n")
                elif command:
                    raise ValueError("Lệnh không hợp lệ. Gõ help.")
            except ValueError as error:
                print(text(error))
            except (EOFError, KeyboardInterrupt):
                write_json(state_path, state)
                print("\nĐã lưu tiến độ.")
                return
            if changed or cursor != previous:
                state["cursor"] = cursor
                write_json(state_path, state)


def group_at(packet, arg):
    if not arg.isdecimal() or not 1 <= int(arg) <= len(packet.group_order):
        raise ValueError("Số nhóm không hợp lệ. Gõ groups để xem danh sách.")
    return packet.group_order[int(arg) - 1]


def move(packet, cursor, labels, command):
    index = packet.number[cursor] - 1
    if command == "p":
        return packet.order[max(0, index - 1)]
    ahead = packet.order[index + 1:] + packet.order[:index]
    return next((key for key in ahead if key not in labels), cursor)


def ask_decision(reviewer):
    grade = input("Grade 0 (không cần ưu tiên), 1 (xem thêm), 2 (xử lý ưu tiên), trống để hủy: ").strip()
    if not grade:
        return None
    if grade not in ("0", "1", "2"):
        raise ValueError("Grade phải là 0, 1 hoặc 2")
    reason = input("Lý do: ").strip()
    reference = input("Evidence reference (tệp và dòng hoặc thời điểm): ").strip()
    if not reason or not reference:
        raise ValueError("Cần cả lý do và evidence reference")
    if input(f"Lưu grade {grade} với reviewer {text(reviewer)}? Gõ yes: ").strip() != "yes":
        return None
    return {"grade": int(grade), "reviewer": reviewer.strip(), "evidence": f"Lý do: {reason}\nEvidence: {reference}"}

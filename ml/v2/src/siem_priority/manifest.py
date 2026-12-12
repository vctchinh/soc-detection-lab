"""Metadata gates and explicit read-only access to declared evidence."""
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path

SCHEMA = "ssh-priority-dataset-v2-draft-1"
ROLES = ("train", "validation", "test")
LABELS = {"ROUTINE", "NEEDS_REVIEW"}


class Manifest:
    def __init__(self, path):
        self.path = path
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema") != SCHEMA:
            raise ValueError("unsupported dataset manifest schema")
        self.sources = self._unique(data["sources"], "id")
        self.groups = self._unique(data["groups"], "id")
        self.cases = self._unique(data["cases"], "id")
        self._validate()

    @staticmethod
    def _unique(rows, key):
        values = {row[key]: row for row in rows}
        if len(values) != len(rows) or any(not isinstance(k, str) or not k for k in values):
            raise ValueError("duplicate or invalid manifest identifier")
        return values

    def _validate(self):
        roles_by_lineage = {}
        for source in self.sources.values():
            path, digest = source["path"], source["sha256"]
            if (not isinstance(path, str) or not path or not isinstance(digest, str) or len(digest) != 64
                    or any(c not in "0123456789abcdef" for c in digest)):
                raise ValueError("invalid source path or digest")
        case_roles = {}
        for key, group in self.groups.items():
            role = group["role"]
            refs = group["source_ids"]
            lineages = group["lineage"]
            if role not in (*ROLES, "development", "unassigned") or not lineages or not refs:
                raise ValueError("invalid role, lineage or source references")
            if not set(refs) <= self.sources.keys():
                raise ValueError("unknown group source reference")
            if role in ROLES:
                if not group.get("independence_verified") or (role in {"validation", "test"}
                        and group.get("prediction_exposure") != "unseen"):
                    raise ValueError("ineligible supervised group")
                if group.get("support_priority") not in LABELS:
                    raise ValueError("declare one priority for minimum group support")
                identities = [("lineage", item) for item in lineages]
                identities += [("sha256", self.sources[ref]["sha256"]) for ref in refs
                               if self.sources[ref]["kind"] in {"manager_alerts", "host_auth", "snapshot"}]
                for identity in identities:
                    prior = roles_by_lineage.setdefault(identity, (role, key))
                    if prior != (role, key):
                        raise ValueError("lineage or identical telemetry shared by supervised groups")
            case_roles[key] = role
        for case in self.cases.values():
            group_id, label = case["group_id"], case["priority"]
            if group_id not in case_roles or label not in (*LABELS, None):
                raise ValueError("invalid case group or target")
            refs = case["evidence_ids"]
            if not set(refs) <= self.sources.keys():
                raise ValueError("unknown case evidence reference")
            if label is not None:
                if (case.get("adjudication") != "approved" or not case.get("reviewer_ref")
                        or not case.get("rationale_ref")):
                    raise ValueError("priority requires adjudication")
                group_sources = set(self.groups[group_id]["source_ids"])
                if (not refs or not set(refs) <= group_sources or
                        not {"manager_alerts", "host_auth"} <= {self.sources[ref]["kind"] for ref in refs}):
                    raise ValueError("priority requires linked Manager and source authentication evidence")
                self._validate_row_ref(case.get("alert_ref"), refs, "manager_alerts")
                if not case.get("auth_refs"):
                    raise ValueError("priority requires source authentication rows")
                for reference in case["auth_refs"]:
                    self._validate_row_ref(reference, refs, "host_auth")

    def _validate_row_ref(self, reference, evidence_ids, expected_kind):
        if not isinstance(reference, dict):
            raise ValueError("missing adjudication row reference")
        source_id, line = reference.get("source_id"), reference.get("line")
        if (source_id not in evidence_ids or self.sources[source_id]["kind"] != expected_kind
                or type(line) is not int or line < 1):
            raise ValueError("invalid adjudication row reference")

    def support(self):
        support = {role: {label: set() for label in sorted(LABELS)} for role in ROLES}
        for case in self.cases.values():
            group_id, label = case["group_id"], case["priority"]
            role = self.groups[group_id]["role"]
            if role in ROLES and label == self.groups[group_id]["support_priority"]:
                support[role][label].add(group_id)
        return {role: dict(Counter({label: len(groups) for label, groups in counts.items()}))
                for role, counts in support.items()}

    def source_path(self, group_id, source_id):
        group = self.groups[group_id]
        if group["role"] == "test":
            raise ValueError("independent test release is outside this scaffold")
        if source_id not in group["source_ids"]:
            raise ValueError("source not attached to group")
        source = self.sources[source_id]
        path = Path(source["path"])
        if not path.is_absolute():
            path = self.path.parent / path
        with path.open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != source["sha256"]:
                raise ValueError(f"source checksum mismatch: {source_id}")
        return path

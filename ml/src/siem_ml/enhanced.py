"""Read-only Enhanced Annotation scoring and semantic projection."""

import argparse
from collections import OrderedDict
from dataclasses import replace
import json
from pathlib import Path
import re

import numpy as np
from threadpoolctl import threadpool_limits

from . import artifacts
from .alerts import History, adapt, object_or_empty, unwrap
from .features import Contract, FIELDS, HISTORY_FIELDS, MISSING, extract, register_feature, status
from .prediction import records

AUTH = re.compile(r"\b(sshd|sudo)(?:\[\d+\])?:")
HTTP = re.compile(r'"(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE) \S+ HTTP/[^"]+" (\d{3})')
SEMANTICS = ("auth_event", "privilege_event", "observed_http_method", "observed_http_status",
             "routine_event", "dns_activity", "transport_behavior")
SOURCE_FIELDS = ("source", "decoder_family", "protocol", "dst_port_bucket", "app_protocol",
                 "has_network_tuple", "has_http", "has_dns")
RULE_FIELDS = ("rule_id", "rule_level", "rule_group_family", "signature_id", "signature_severity")

for name in (*SEMANTICS, "decoder_family"):
    register_feature(name, lambda view, field=name: view.alert.data["_enhanced"][field], "category", "enum",
                     "Current normalized event semantics: " + name)


def contract(kind):
    columns = {
        "full": (*SEMANTICS, *HISTORY_FIELDS, *SOURCE_FIELDS, *RULE_FIELDS),
        "semantic_ablation": (*SEMANTICS, *HISTORY_FIELDS),
        "rule_only": RULE_FIELDS,
    }[kind]
    return Contract("enhanced_annotation_" + kind, "enhanced-annotation-1",
                    columns, {k: FIELDS[k][1] for k in columns})


def semantic_alert(raw, alert):
    text = raw.get("full_log")
    text = text if isinstance(text, str) else ""
    auth, privilege, routine = MISSING, MISSING, MISSING
    if match := AUTH.search(text):
        body = text[match.end():].strip().lower()
        if match[1] == "sshd":
            if any(term in body for term in ("failed password", "authentication failure", "maximum authentication attempts",
                                               "too many authentication failures")):
                auth = "ssh_failure"
            elif body.startswith(("accepted publickey ", "accepted password ", "accepted keyboard-interactive")):
                auth = "ssh_success"
            elif "session opened" in body or "session closed" in body:
                auth = "ssh_lifecycle"
            else:
                auth = "ssh_other"
        elif any(x in body for x in ("a password is required", "authentication failure", "not in sudoers")):
            privilege = "sudo_denied"
        elif "user=root" in body and "; command=" in body:
            privilege = "sudo_root_command"
        elif "sudo:session" in body:
            privilege = "sudo_session"
        else:
            privilege = "sudo_other"
    syscheck = object_or_empty(raw.get("syscheck"))
    if syscheck.get("event") in {"added", "modified", "deleted"}:
        routine = "file_change"
    elif "freshclam" in text.lower() and re.search(r"updated|up-to-date|ClamAV update process started", text, re.IGNORECASE):
        routine = "antivirus_update"
    http = object_or_empty(alert.data.get("http"))
    native_http = HTTP.search(text)
    method = http.get("http_method") or (native_http[1] if native_http else None)
    code = http.get("status") or (native_http[2] if native_http else None)
    proto = str(alert.data.get("proto", "")).lower()
    network = {
        "icmp": "icmp_echo" if str(alert.data.get("icmp_type")) in {"8", "128"} else "icmp_other",
        "ipv6-icmp": "icmp_echo" if str(alert.data.get("icmp_type")) == "128" else "icmp_other",
        "tcp": "connection_observation",
        "udp": "datagram_observation",
    }.get(proto, MISSING)
    decoder = alert.decoder or ""
    known_decoders = {"sshd", "sudo", "pam", "json", "web-accesslog", "apache-errorlog", "freshclam", "dovecot"}
    return replace(alert, data=alert.data | {"_enhanced": {
        "auth_event": auth, "privilege_event": privilege, "routine_event": routine,
        "observed_http_method": method.lower() if method in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE",
                                                              "OPTIONS", "CONNECT", "TRACE"} else MISSING,
        "observed_http_status": status(code),
        "dns_activity": "dns_message" if isinstance(alert.data.get("dns"), dict) else MISSING,
        "transport_behavior": network,
        "decoder_family": decoder if decoder in known_decoders else "other" if decoder else MISSING,
    }})


def project(raw, alert, state, columns):
    return extract(semantic_alert(unwrap(raw), alert), state, columns)


def probability(model, matrix, size, temperature=1.0):
    raw = model.predict_proba(matrix)
    if temperature != 1.0:
        # Keep exact zeros for classes absent from this arm's training support.
        raw = raw ** (1.0 / temperature)
        raw /= raw.sum(axis=1, keepdims=True)
    scores = np.zeros((len(raw), size))
    scores[:, np.asarray(model.classes_, dtype=int)] = raw
    return scores


class EnhancedReplay:
    """One ordered Manager stream. Original alert metadata stays in every output row."""

    def __init__(self, bundle, partition):
        self.model, self.prep, self.contract, self.meta = bundle
        self.partition = partition
        self.state = History(**self.meta["history"])
        self.seen = OrderedDict()
        self.ordinal = 0

    def predict(self, batch):
        outputs, features, positions = [], [], []
        for raw in batch:
            self.ordinal += 1
            try:
                document = unwrap(raw)
            except ValueError:
                document = {}
            out = {"alert_id": document.get("id"), "arrival_seq": self.ordinal,
                   "wazuh_severity": object_or_empty(document.get("rule")).get("level"),
                   "predicted_behavior": None, "confidence": None, "accepted": False,
                   "model_version": self.meta["model_version"], "class_scores": None, "score_status": "unsupported"}
            outputs.append(out)
            try:
                alert = adapt(raw, domain="local", partition=self.partition, ordinal=self.ordinal)
            except (ValueError, TypeError, AttributeError):
                continue
            if alert.dedup_key in self.seen:
                out["score_status"] = "duplicate"
                continue
            self.seen[alert.dedup_key] = None
            if len(self.seen) > 32768:
                self.seen.popitem(last=False)
            features.append(project(document, alert, self.state, self.contract.columns))
            positions.append(len(outputs)-1)
        if features:
            data = self.contract.transform(dict(zip(self.contract.columns, zip(*features), strict=True)))
            classes = self.meta["taxonomy"]
            scores = probability(self.model, self.prep.transform(data), len(classes), self.meta["temperature"])
            for pos, scores_row in zip(positions, scores, strict=True):
                index = int(scores_row.argmax())
                confidence = float(scores_row[index])
                accepted = confidence >= self.meta["confidence_threshold"]
                outputs[pos].update(predicted_behavior=classes[index] if accepted else None, confidence=confidence,
                                    accepted=accepted, score_status="accepted" if accepted else "abstained",
                                    class_scores=dict(zip(classes, scores_row.tolist(), strict=True)))
        return outputs


def main(argv=None):
    from itertools import islice

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--trust-local-artifact", action="store_true")
    args = parser.parse_args(argv)
    with threadpool_limits(limits=1):
        loaded = artifacts.load(args.bundle, trusted=args.trust_local_artifact)
        if loaded[3].get("taxonomy_version") != "enhanced-annotation-1":
            raise ValueError("Expected Enhanced Annotation bundle")
        replay = EnhancedReplay(loaded, args.input.parent.name)
        stream = records(args.input)
        with args.out.open("x", encoding="utf-8") as output:
            while batch := list(islice(stream, 128)):
                for row in replay.predict(batch):
                    output.write(json.dumps(row, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()

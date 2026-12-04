"""Pinned AIT-ADS streaming adapter and compact derived cache."""
from bisect import bisect_right
from collections import Counter
import csv
import hashlib
import json
import math
from pathlib import Path
import struct
import tempfile

import numpy as np

from .alerts import (CLOCK_POLICY, SCHEMA, History, SOURCES, adapt, classify, fingerprint,
                     object_or_empty, original_clock)
from .common import digest_file, digest_json, read_json, write_json
from .features import FIELDS, extract

LOADERS = {}


def register_loader(name, loader, verifier):
    if name in LOADERS:
        raise ValueError("Duplicate dataset adapter")
    LOADERS[name] = loader, verifier


ANNOTATION_PARSER = "ait-annotation-txt-utf8-lf-v1"
DEDUP_POLICY = "canonical-first-per-scenario-v1"


def verify_file(root, name, expected):
    path = root / name
    if not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError("Missing or invalid AIT-ADS input: " + name)
    if digest_file(path) != expected["sha256"]:
        raise ValueError("AIT-ADS SHA-256 mismatch: " + name)
    return expected | {"bytes": path.stat().st_size}


def verify(root, spec):
    files = {}
    expected_json = {k for k in spec["files"] if k.startswith("ait_ads/")}
    if {str(p.relative_to(root)) for p in (root / "ait_ads").glob("*.json")} != expected_json:
        raise ValueError("AIT-ADS file inventory mismatch")
    for name, expected in spec["files"].items():
        files[name] = verify_file(root, name, expected)
    annotations = spec["annotations"]
    expected_txt = {file["path"] for file in annotations["files"].values()}
    actual_txt = {p.relative_to(root).as_posix() for p in (root / annotations["directory"]).glob("*.txt")}
    if expected_txt != actual_txt:
        raise ValueError(f"AIT-ADS annotation inventory mismatch. Missing {sorted(expected_txt - actual_txt)}, "
                         f"unexpected {sorted(actual_txt - expected_txt)}")
    verified = {scenario: verify_file(root, file["path"], file)
                for scenario, file in sorted(annotations["files"].items())}
    return {"files": files, "annotations": annotations | {"files": verified, "parser": ANNOTATION_PARSER},
            "source_version": spec["source_version"], "license": spec["license"],
            "upstream_revision": spec["upstream_revision"], "schema": SCHEMA, "clock_policy": CLOCK_POLICY,
            "dedup_policy": DEDUP_POLICY}


class Intervals:
    def __init__(self, path):
        self.rows = {}
        self.episodes = {}
        with path.open(newline="", encoding="utf-8") as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames != ["scenario", "attack", "start", "end"]:
                raise ValueError("Unexpected labels.csv schema")
            for i, row in enumerate(reader, start=1):
                start, end = float(row["start"]), float(row["end"])
                if not math.isfinite(start) or not math.isfinite(end) or not start < end:
                    raise ValueError("Invalid interval")
                self.rows.setdefault(row["scenario"], []).append((start, end, i))
                self.episodes[i] = row
        for scenario, rows in self.rows.items():
            rows.sort()
            if any(a[1] > b[0] for a, b in zip(rows, rows[1:])):
                raise ValueError(f"Ambiguous interval overlap in {scenario}")
        self.starts = {s: tuple(r[0] for r in rows) for s, rows in self.rows.items()}

    def at(self, scenario, clock):
        if clock is None:
            return 0
        offset = bisect_right(self.starts[scenario], clock) - 1
        if offset >= 0:
            _, end, episode = self.rows[scenario][offset]
            if clock < end:
                return episode
        return 0


class Annotation:
    header = "time,name,ip,host,short,time_label,event_label"

    def __init__(self, stream, path="annotation", expected_rows=None):
        self.stream = iter(stream)
        self.path = path
        self.line = 0
        self.expected_rows = expected_rows
        if self.read_line() != self.header:
            raise ValueError(f"{path}: invalid annotation header, expected {self.header}")
        self.seen = {}
        self.counts = Counter()

    def read_line(self):
        raw = next(self.stream, None)
        if raw is None:
            return None
        self.line += 1
        try:
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{self.path}:{self.line}: annotation is not UTF-8") from exc
        if not raw.endswith("\n") or "\r" in raw or "\x00" in raw:
            raise ValueError(f"{self.path}:{self.line}: expected LF-terminated annotation text")
        return raw[:-1]

    def consume(self, row, scope, clock, ordinal):
        raw = self.read_line()
        if raw is None:
            raise ValueError(f"{self.path}: annotation missing rows at {scope} ordinal {ordinal}")
        fields = raw.split(",")
        if len(fields) != 7 or not all(fields) or not fields[0].isascii() or not fields[0].isdigit():
            raise ValueError(f"{self.path}:{self.line}: malformed seven-column annotation row")
        secs, name, observer, _, _, raw_phase, annotation = fields
        if scope == "aminer":
            actual_name = row["AnalysisComponent"]["AnalysisComponentName"]
            actual_observer = row["AMiner"]["ID"]
        else:
            actual_name = row["rule"]["description"]
            if not actual_name.startswith("Suricata: "):
                actual_name = "Wazuh: " + actual_name
            actual_observer = row["agent"].get("ip")
        self.counts["rows"] += 1
        if clock is None or str(int(clock)) != secs or actual_name != name or actual_observer != observer:
            raise ValueError(f"{self.path}:{self.line}: annotation ordinal, time, name, observer or source mismatch at {scope} {ordinal}")
        label = (annotation, raw_phase)
        key = hashlib.blake2b(f"{secs}\0{name}\0{observer}".encode(), digest_size=16).digest()
        if self.seen.setdefault(key, label) != label:
            raise ValueError("Conflicting annotation keys")
        self.counts["positive"] += annotation != "-"
        return annotation, raw_phase

    def finish(self):
        if self.read_line() is not None:
            raise ValueError(f"{self.path}: annotation contains extra rows")
        if self.expected_rows is not None and self.counts["rows"] != self.expected_rows:
            raise ValueError(f"{self.path}: annotation row count mismatch")
        self.counts["unique_alignment_keys"] = len(self.seen)
        self.counts["repeated_alignment_rows_excess"] = self.counts["rows"] - len(self.seen)
        self.counts["conflicts"] = 0


META = [("ordinal", "<u4"), ("episode", "<u2"), ("annotation", "<u2"), ("time_bin", "<u4"),
        ("template", "<u2"), ("key", "V16")]


def row_dtype(names):
    return np.dtype(META + [(k, "<u2" if FIELDS[k][1]["dtype"] == "category" else "<f4") for k in names])


class Codes:
    def __init__(self, names):
        self.values = {k: {} for k in names if FIELDS[k][1]["dtype"] == "category"}
        self.values.update(annotation={"-": 0}, template={})

    def id(self, name, value):
        mapping = self.values[name]
        if len(mapping) >= 65535 and value not in mapping:
            raise ValueError("Categorical vocabulary exceeds cache capacity")
        return mapping.setdefault(value, len(mapping))


def _records(path):
    with path.open("rb") as stream:
        for index, line in enumerate(stream, 1):
            obj = json.loads(line)
            if not isinstance(obj, dict):
                raise ValueError(f"Non-object AIT row at {index}")
            yield index, obj, line


def build_cache(root, manifest, names, history_config, destination, identity):
    intervals = Intervals(root / "labels.csv")
    if digest_file(root / "labels.csv") != manifest["files"]["labels.csv"]["sha256"]:
        raise ValueError("labels.csv changed before cache preparation")
    codes = Codes(names)
    report = {}
    record = struct.Struct("<IHHIH16s" + "".join("H" if k in codes.values else "f" for k in names))
    assert record.size == row_dtype(names).itemsize
    annotations = manifest["annotations"]["files"]
    if set(annotations) != set(intervals.rows):
        raise ValueError("Annotation and interval scenarios differ")
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".prepare-") as temporary:
        stage = Path(temporary) / "cache"
        stage.mkdir()
        for scenario, spec in sorted(annotations.items()):
            member = spec["path"]
            with (root / member).open("rb") as stream, (stage / f"{scenario}.bin").open("wb") as out:
                annotation_sha = hashlib.sha256()

                def hashed_lines():
                    for line in stream:
                        annotation_sha.update(line)
                        yield line

                annotation = Annotation(hashed_lines(), member, spec["rows"])
                seen = {}
                counts = Counter()
                crossed = Counter()
                history = History(**history_config)
                for scope in ("wazuh", "aminer"):
                    name = f"ait_ads/{scenario}_{scope}.json"
                    sha = hashlib.sha256()
                    rows = 0
                    for ordinal, alert, raw in _records(root / name):
                        rows += 1
                        sha.update(raw)
                        data = object_or_empty(alert.get("data"))
                        source = classify(alert, data)
                        counts["input:" + source] += 1
                        if scope == "aminer":
                            clock = alert["LogData"]["DetectionTimestamp"][-1]
                            origin = "aminer.detection"
                        else:
                            clock, origin = original_clock(alert, data)
                        raw_annotation, raw_phase = annotation.consume(alert, scope, clock, ordinal)
                        counts["annotated:" + source] += raw_annotation != "-"
                        if source not in SOURCES:
                            continue
                        canonical = adapt(alert, domain="ait", partition=scenario, ordinal=ordinal,
                                          clock=clock, origin=origin)
                        episode = intervals.at(scenario, canonical.event_time)
                        phase = intervals.episodes[episode]["attack"] if episode else "outside"
                        crossed[(phase, raw_phase, raw_annotation)] += 1
                        identity_value = (episode, raw_annotation)
                        if canonical.dedup_key in seen:
                            counts["dedup:" + source] += 1
                            if seen[canonical.dedup_key] != identity_value:
                                counts["dedup_label_disagreement"] += 1
                                raise ValueError("Conflicting labels for canonical duplicate")
                            continue
                        seen[canonical.dedup_key] = identity_value
                        vector = extract(canonical, history, names)
                        encoded = [codes.id(k, v) if k in codes.values else v for k, v in zip(names, vector)]
                        rule = canonical.rule.get("id")
                        signature = object_or_empty(data.get("alert")).get("signature_id")
                        template = f"{source}:{signature if source == 'suricata_eve' else rule}"
                        out.write(record.pack(ordinal, episode, codes.id("annotation", raw_annotation),
                                              int(canonical.available_at // 900), codes.id("template", template),
                                              canonical.dedup_key, *encoded))
                        counts["retained:" + source] += 1
                        counts["clock:" + origin] += 1
                    expected = manifest["files"][name]
                    if rows != expected["rows"] or sha.hexdigest() != expected["sha256"]:
                        raise ValueError("Dataset changed or row count mismatch: " + name)
                annotation.finish()
                if annotation_sha.hexdigest() != spec["sha256"]:
                    raise ValueError("Annotation changed during cache preparation: " + member)
                report[scenario] = {"counts": dict(counts), "history": dict(history.stats),
                                    "annotation_file": member,
                                    "annotation_counts": dict(annotation.counts),
                                    "label_crosswalk": [[*key, n] for key, n in sorted(crossed.items())]}
                print(f"Prepared {scenario}", flush=True)
        vocab = {k: list(v) for k, v in codes.values.items()}
        checks = {p.name: digest_file(p) for p in stage.glob("*.bin")}
        write_json(stage / "manifest.json", {
            "identity": identity, "dataset": manifest, "names": names, "vocab": vocab, "scenarios": report,
            "episodes": intervals.episodes, "sha256": checks, "cache_format": "fixed-width canonical features v1",
        })
        if destination.exists():
            raise FileExistsError(destination)
        stage.rename(destination)


def implementation_digest():
    return digest_json({p.name: digest_file(p) for p in sorted(Path(__file__).parent.glob("*.py"))})


def cache_identity(names, history):
    root = Path(__file__).parent
    return {"schema": SCHEMA, "clock_policy": CLOCK_POLICY, "names": names, "history": history,
            "projection_sha256": digest_json({k: digest_file(root / k)
                                              for k in ("alerts.py", "datasets.py", "features.py")})}


class Cache:
    def __init__(self, location):
        self.path = location
        self.info = read_json(location / "manifest.json")
        self.dtype = row_dtype(self.info["names"])
        for name, sha in self.info["sha256"].items():
            path = location / name
            if path.is_symlink() or path.stat().st_size % self.dtype.itemsize or digest_file(path) != sha:
                raise ValueError("Cache integrity mismatch: " + name)
        self.vocab = {name: np.asarray(values, dtype=object) for name, values in self.info["vocab"].items()}

    def rows(self, scenario):
        return np.memmap(self.path / (scenario + ".bin"), dtype=self.dtype, mode="r")

    def columns(self, rows, contract):
        return contract.transform({k: self.vocab[k][rows[k]] if k in self.vocab else rows[k]
                                   for k in contract.columns})


register_loader("ait_alert_jsonl_v1", build_cache, verify)

"""Validated dataset loaders. Test labels are only read by explicit evaluation."""
from dataclasses import dataclass
import csv
from pathlib import Path
from typing import Callable

import numpy as np

from .common import CLASSES, digest_file
from .features import parse_value


@dataclass
class Table:
    features: dict
    labels: np.ndarray


LOADERS: dict[str, Callable] = {}


def register_loader(name, loader, verifier):
    if name in LOADERS:
        raise ValueError(f"Dataset loader already registered: {name}")
    LOADERS[name] = (loader, verifier)


def _path(root, spec):
    path = (root / spec["file"]).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("Dataset path escapes the input directory")
    return path


def verify(root: Path, config: dict, roles=("train", "test")):
    result = {}
    header = config["header"]
    if len(header) != len(set(header)) or not {"id", "label", "attack_cat"} <= set(header):
        raise ValueError("Invalid declared dataset header")
    for role in roles:
        spec = config[role]
        path = _path(root, spec)
        digest = digest_file(path)
        if digest != spec["sha256"]:
            raise ValueError(f"{role}: SHA-256 mismatch")
        with path.open(encoding="utf-8-sig", newline="") as stream:
            rows = csv.reader(stream, strict=True)
            if next(rows) != header:
                raise ValueError(f"{role}: header mismatch")
            count = 0
            for row in rows:
                if len(row) != len(header):
                    raise ValueError(f"{role}: malformed row width")
                count += 1
        if count != spec["rows"]:
            raise ValueError(f"{role}: row count mismatch")
        result[role] = spec | {"bytes": path.stat().st_size, "columns": len(header)}
    return result


def load_unsw(root: Path, config: dict, role: str, field_specs: dict, inputs):
    spec = config[role]
    path = _path(root, spec)
    # Verify before consuming and after parsing, guarding the checksum gate against edits.
    if digest_file(path) != spec["sha256"]:
        raise ValueError(f"{role}: SHA-256 mismatch")
    labels = np.empty(spec["rows"], dtype=np.int8)
    data = {k: np.empty(spec["rows"], dtype=object if field_specs[k]["dtype"] == "category" else np.float64)
            for k in inputs}
    class_ids = {name: i for i, name in enumerate(CLASSES)}
    category_cache = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.reader(stream, strict=True)
        header = next(rows)
        if header != config["header"]:
            raise ValueError(f"{role}: header mismatch")
        target, binary = header.index("attack_cat"), header.index("label")
        columns = [(k, header.index(k), field_specs[k]) for k in inputs]
        count = 0
        for index, row in enumerate(rows):
            if index >= len(labels) or len(row) != len(header):
                raise ValueError(f"{role}: schema/count mismatch on row {index + 2}")
            label = row[target]
            if label not in class_ids or row[binary] != ("0" if label == "Normal" else "1"):
                raise ValueError(f"{role}: invalid or inconsistent target on row {index + 2}")
            labels[index] = class_ids[label]
            for key, pos, field in columns:
                value = parse_value(key, row[pos], field)
                if isinstance(value, str):
                    value = category_cache.setdefault(value, value)
                data[key][index] = value
            count += 1
    if count != spec["rows"] or digest_file(path) != spec["sha256"]:
        raise ValueError(f"{role}: count or hash changed")
    return Table(data, labels)


register_loader("unsw_csv_v1", load_unsw, verify)

"""Versioned input contracts and deterministic feature transformations."""
from dataclasses import dataclass
from datetime import datetime
import math
from typing import Callable

import numpy as np

from .common import RESERVED, digest_json

DERIVED: dict[str, Callable] = {}


def register_derived(name: str, function: Callable):
    if name in DERIVED:
        raise ValueError(f"Derived feature already registered: {name}")
    DERIVED[name] = function


def _sum(values):
    return values[0] + values[1]


register_derived("sum_pair_v1", _sum)


@dataclass(frozen=True)
class Contract:
    name: str
    version: str
    transform_version: str
    fields: dict
    columns: tuple[str, ...]
    protocol: str
    deployment: str

    def __post_init__(self):
        if (not self.version or self.transform_version != "log1p-f32-v1"
                or self.protocol not in {"full", "reduced"}
                or not self.columns or len(set(self.columns)) != len(self.columns)):
            raise ValueError("Invalid version, transform, protocol or feature order")
        for key in self.columns:
            spec = self.fields.get(key, {})
            keys = spec.get("inputs", [])
            if key in RESERVED or spec.get("dtype") not in {"integer", "float", "category"}:
                raise ValueError(f"Invalid predictor: {key}")
            if spec.get("missing") != "reject":
                raise ValueError(f"Unsupported missing policy: {key}")
            if "derived" in spec and (spec["derived"] not in DERIVED or not keys
                                     or any(x in RESERVED or x not in self.fields
                                            or "derived" in self.fields[x] for x in keys)):
                raise ValueError(f"Invalid derived inputs: {key}")

    @property
    def inputs(self):
        return tuple(dict.fromkeys(x for key in self.columns for x in self.fields[key].get("inputs", [key])))

    def snapshot(self):
        keys = set(self.columns) | set(self.inputs)
        return {"name": self.name, "version": self.version, "transform_version": self.transform_version,
                "fields": {key: self.fields[key] for key in sorted(keys)}, "columns": list(self.columns),
                "protocol": self.protocol, "deployment": self.deployment}

    @property
    def digest(self):
        return digest_json(self.snapshot())

    @classmethod
    def from_snapshot(cls, data):
        return cls(**(data | {"columns": tuple(data["columns"])}))

    def parse(self, data: dict):
        if set(data) != set(self.inputs):
            raise ValueError("input_schema_mismatch")
        return {key: parse_value(key, data[key], self.fields[key]) for key in self.inputs}

    def transform(self, table, *, raw_projection=False):
        columns = {}
        for key in self.columns:
            spec = self.fields[key]
            values = (DERIVED[spec["derived"]]([table[x] for x in spec["inputs"]])
                      if "derived" in spec else table[key])
            if spec["dtype"] == "category":
                values = np.char.lower(np.asarray(values, dtype=str))
                if not raw_projection and key == "proto" and self.protocol == "reduced":
                    values = np.where(np.isin(values, ("tcp", "udp", "icmp")), values, "other")
            else:
                values = np.asarray(values, dtype=np.float64)
                if not np.isfinite(values).all() or (values < 0).any():
                    raise ValueError(f"{key}: invalid numeric feature")
                values = values if raw_projection else np.log1p(values).astype(np.float32)
            columns[key] = values
        return columns


def parse_value(key: str, raw, spec: dict):
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"{key}: missing_or_invalid")
    if spec["dtype"] == "category":
        if not isinstance(raw, str) or not raw.strip() or len(raw.strip()) > 128:
            raise ValueError(f"{key}: missing_or_invalid_category")
        return raw.strip().lower()
    try:
        if spec["dtype"] == "integer":
            if not isinstance(raw, (str, int)):
                raise ValueError
            value = int(raw)
        else:
            if not isinstance(raw, (str, float, int)):
                raise ValueError
            value = float(raw)
        if not math.isfinite(value) or not 0 <= value <= 2**53 - 1:
            raise ValueError
        if spec.get("minimum") is not None and value < spec["minimum"]:
            raise ValueError
        if spec.get("maximum") is not None and value > spec["maximum"]:
            raise ValueError
        return value
    except (ValueError, TypeError, OverflowError):
        raise ValueError(f"{key}: missing_or_out_of_domain") from None


def contracts(config):
    result = {}
    for name, spec in config["sets"].items():
        result[name] = Contract(name, config["version"], config["transform_version"], config["fields"],
                                tuple(spec["columns"]), spec["protocol"], spec["deployment"])
    return result


def project_eve_flow(event: dict, contract: Contract):
    """Offline schema projection only. Returned values carry no producer parity claim."""
    if event.get("event_type") != "flow" or not isinstance(event.get("flow"), dict):
        raise ValueError("unsupported_event_type")
    flow = event["flow"]
    paths = {"spkts": "pkts_toserver", "dpkts": "pkts_toclient",
             "sbytes": "bytes_toserver", "dbytes": "bytes_toclient"}
    mapping = {"proto": event.get("proto")} | {key: flow.get(path) for key, path in paths.items()}
    if "dur" in contract.inputs:
        try:
            start, end = (datetime.fromisoformat(flow[k]) for k in ("start", "end"))
            if start.tzinfo is None or end.tzinfo is None:
                raise ValueError
            mapping["dur"] = (end - start).total_seconds()
        except (KeyError, TypeError, ValueError):
            raise ValueError("invalid_flow_duration") from None
    if not set(contract.inputs) <= mapping.keys():
        raise ValueError("unsupported_eve_contract")
    return contract.parse({key: mapping[key] for key in contract.inputs})

"""Gated Isolation Forest fit, frozen reference percentiles and trusted artifacts."""
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
import fcntl
import json
from math import isfinite
import os
from pathlib import Path
import re
import tempfile

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from threadpoolctl import threadpool_limits

from .anomaly import COLUMNS, SCHEMA, vector
from .collection import digest, write_json
from .reference import gate, inspect

FILES = {"forest.joblib", "metadata.json", "calibration.json"}
BUNDLE = "ssh-if-bundle-1"


def percentile(sorted_values, raw):
    if not sorted_values:
        raise ValueError("empty calibration")
    return (bisect_left(sorted_values, raw) + bisect_right(sorted_values, raw)) / (2 * len(sorted_values))


def matrix(rows):
    return np.asarray(rows, dtype=np.float32)


def fit_estimator(config, fitting, calibration):
    if config.get("n_jobs") != 1:
        raise ValueError("pilot estimator requires one worker")
    with threadpool_limits(limits=1):
        model = IsolationForest(**config)
        model.fit(matrix(fitting))
        scores = sorted(map(float, -model.score_samples(matrix(calibration))))
    if not scores or not all(map(isfinite, scores)):
        raise ValueError("invalid calibration scores")
    return model, scores


@dataclass(frozen=True)
class Scorer:
    model: IsolationForest
    candidate: str
    version: str
    reference: tuple

    def score(self, features):
        raw = -float(self.model.score_samples(matrix([vector(features, self.candidate)]))[0])
        if not isfinite(raw):
            raise ValueError("invalid anomaly score")
        return raw, percentile(self.reference, raw)


def fit(reference, config, destination, run_id):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", run_id):
        raise ValueError("invalid model version")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    cohort = inspect(reference, config)
    readiness = gate(reference, cohort, config, destination.parent)
    if readiness["status"] != "READY FOR PILOT TRAINING":
        return readiness
    with tempfile.TemporaryDirectory(prefix=".ssh-if-", dir=destination.parent) as tmp:
        stage = Path(tmp) / "bundle"
        stage.mkdir(mode=0o700)
        for name, columns in COLUMNS.items():
            model, scores = fit_estimator(config["estimator"], cohort.matrix["fit", name], cohort.matrix["calibration", name])
            path = stage / name
            path.mkdir()
            joblib.dump(model, path / "forest.joblib", compress=3)
            write_json(path / "metadata.json", {
                "schema": BUNDLE, "features": SCHEMA, "columns": list(columns),
                "version": f"{run_id}-{name}", "candidate": name, "reference_sha256": reference.sha256,
                "normalization": "held-out-reference-midrank-ecdf", "sklearn_version": sklearn.__version__,
                "estimator": config["estimator"], "fit_rows": len(cohort.matrix["fit", name]),
                "calibration_rows": len(scores), "hybrid": config["hybrid"],
                "clock_policy": "wazuh_timestamp_proxy",
            })
            write_json(path / "calibration.json", scores)
            write_json(path / "sha256.json", {f: digest(path / f) for f in sorted(FILES)})
            verify(path)
        write_json(stage / "gate.json", readiness)
        with (destination.parent / ".if-publish.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if destination.exists() or destination.is_symlink():
                raise FileExistsError(destination)
            os.rename(stage, destination)
    return readiness | {"artifact": str(destination)}


def read_bundle(path):
    hashes = json.loads((path / "sha256.json").read_text())
    if set(hashes) != FILES or {p.name for p in path.iterdir()} != FILES | {"sha256.json"}:
        raise ValueError("unexpected bundle contents")
    for name in FILES:
        member = path / name
        if member.is_symlink() or not member.is_file() or hashes[name] != digest(member):
            raise ValueError("bundle checksum mismatch")
    m = json.loads((path / "metadata.json").read_text())
    scores = tuple(json.loads((path / "calibration.json").read_text()))
    if (not scores or not all(type(x) in (float, int) and isfinite(x) for x in scores)
            or tuple(sorted(scores)) != scores or len(scores) != m["calibration_rows"]):
        raise ValueError("invalid calibration distribution")
    return m, scores


def verify(path):
    m, scores = read_bundle(path)
    if (m.get("schema") != BUNDLE or m.get("features") != SCHEMA or m.get("candidate") not in COLUMNS
            or tuple(m["columns"]) != COLUMNS[m["candidate"]] or m.get("sklearn_version") != sklearn.__version__
            or m.get("normalization") != "held-out-reference-midrank-ecdf"
            or not m.get("version") or m.get("clock_policy") != "wazuh_timestamp_proxy"):
        raise ValueError("bundle incompatible with runtime")
    return m, scores


def load(path, *, trust=False):
    if not trust:
        raise ValueError("trusted local artifact approval required before deserialization")
    m, scores = verify(path)
    model = joblib.load(path / "forest.joblib")
    if type(model) is not IsolationForest or model.n_features_in_ != len(COLUMNS[m["candidate"]]):
        raise ValueError("estimator incompatible with contract")
    return Scorer(model, m["candidate"], m["version"], scores), m

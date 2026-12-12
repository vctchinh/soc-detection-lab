"""Route-bound Isolation Forest bundles and held-out ECDF scoring."""
from dataclasses import dataclass
from math import isfinite

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from .behavior import CONTRACTS, SCHEMA, columns, vector
from .alert_behavior import ALERT_CONTRACTS
from .collection import digest, write_json
from .forest import FILES, fit_estimator, matrix, percentile, read_bundle
from .generalized import GENERALIZED_CONTRACTS
from .native_behavior import NATIVE_CONTRACTS

BUNDLE = "behavioral-if-bundle-1"


@dataclass(frozen=True)
class DomainScorer:
    route: str
    candidate: str
    version: str
    model: IsolationForest
    reference: tuple

    def score_rows(self, rows):
        values = matrix(rows)
        if values.ndim != 2 or not np.isfinite(values).all():
            raise ValueError("nonfinite or invalid anomaly feature matrix")
        raw = -self.model.score_samples(values)
        if not all(map(isfinite, raw)):
            raise ValueError("invalid anomaly score")
        return [(float(value), percentile(self.reference, value)) for value in raw]

    def score(self, values):
        return self.score_rows([vector(values, self.route, self.candidate)])[0]


def verify(path):
    data, scores = read_bundle(path)
    route, candidate = data.get("route"), data.get("candidate")
    registry = CONTRACTS | ALERT_CONTRACTS | NATIVE_CONTRACTS | GENERALIZED_CONTRACTS
    if (route not in registry or candidate not in registry[route] or data.get("schema") != BUNDLE
            or data.get("features") != SCHEMA or tuple(data["columns"]) != columns(route, candidate)
            or data.get("sklearn_version") != sklearn.__version__ or not data.get("version")
            or data.get("normalization") != "held-out-reference-midrank-ecdf"):
        raise ValueError("domain bundle incompatible with runtime")
    return data, scores


def load_scorer(path, *, trust=False):
    if not trust:
        raise ValueError("trusted local artifact approval required before deserialization")
    data, scores = verify(path)
    model = joblib.load(path / "forest.joblib")
    if (type(model) is not IsolationForest or model.n_features_in_ != len(data["columns"])
            or model.n_jobs != 1):
        raise ValueError("estimator incompatible with domain contract")
    return DomainScorer(data["route"], data["candidate"], data["version"], model, scores), data


def save_model(path, route, candidate, config, fit_rows, calibration_rows, metadata):
    model, scores = fit_estimator(config["estimator"], fit_rows, calibration_rows)
    path.mkdir(parents=True)
    joblib.dump(model, path / "forest.joblib", compress=3)
    write_json(path / "metadata.json", metadata | {
        "schema": BUNDLE, "route": route, "candidate": candidate, "features": SCHEMA,
        "columns": columns(route, candidate), "version": (metadata.get("version") or f"ait-lds-{route}-{candidate}-1"),
        "normalization": "held-out-reference-midrank-ecdf", "sklearn_version": sklearn.__version__,
        "estimator": config["estimator"], "fit_rows": len(fit_rows), "calibration_rows": len(scores),
        "hybrid": config["hybrid"],
    })
    write_json(path / "calibration.json", scores)
    write_json(path / "sha256.json", {file: digest(path / file) for file in sorted(FILES)})
    verify(path)

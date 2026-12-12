"""Portable, opt-in Context-only alert ablation bundle."""
from dataclasses import dataclass

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from .alert_behavior import CLOCKS, NETWORK
from .behavior import columns, vector
from .collection import digest, write_json
from .domain_forest import DomainScorer
from .forest import FILES, read_bundle

SCHEMA = "wazuh-alert-quality-context-1"


@dataclass(frozen=True)
class Projection:
    names: tuple
    center: tuple
    scale: tuple

    def apply(self, rows):
        indices = [columns(NETWORK, "context").index(name) for name in self.names]
        data = np.asarray(rows, dtype=np.float64)[:, indices]
        if not np.isfinite(data).all():
            raise ValueError("nonfinite input to alert quality projection")
        robust = np.asarray(self.scale) > 0
        if robust.any():
            data[:, robust] = np.arcsinh((data[:, robust] - np.asarray(self.center)[robust]) /
                                        np.asarray(self.scale)[robust])
        return data


@dataclass(frozen=True)
class ProjectedScorer:
    projection: Projection
    backend: DomainScorer
    candidate = "context"
    route = NETWORK

    @property
    def version(self):
        return self.backend.version

    def score_rows(self, rows):
        return self.backend.score_rows(self.projection.apply(rows))

    def score(self, values):
        return self.score_rows([vector(values, NETWORK, self.candidate)])[0]


def validate_projection(meta):
    names = tuple(meta["columns"])
    full = columns(NETWORK, "context")
    if (not names or tuple(name for name in full if name in names) != names
            or meta["schema"] != SCHEMA or meta["sklearn_version"] != sklearn.__version__
            or meta["clock_policy"] != CLOCKS[NETWORK] or meta["route"] != NETWORK
            or meta["supported_groups"] != ["tcp"] or meta["scope"] != "experimental-wazuh-shadow"
            or meta["observation_semantics"] != "wazuh-alert-only"
            or meta["normalization"] != "held-out-reference-midrank-ecdf"):
        raise ValueError("quality bundle incompatible with TCP Wazuh route")
    center, scale = map(tuple, (meta["center"], meta["scale"]))
    if (len(center) != len(names) or len(scale) != len(names) or not np.isfinite(center).all()
            or not np.isfinite(scale).all() or min(scale) < 0):
        raise ValueError("invalid fit-only projection")
    return Projection(names, center, scale)


def save_quality(path, scorer, metadata):
    path.mkdir(parents=True)
    projection = scorer.projection
    joblib.dump(scorer.backend.model, path / "forest.joblib", compress=3)
    write_json(path / "metadata.json", metadata | {"schema": SCHEMA, "version": scorer.version,
               "columns": projection.names, "center": projection.center, "scale": projection.scale,
               "sklearn_version": sklearn.__version__, "route": NETWORK, "clock_policy": CLOCKS[NETWORK],
               "supported_groups": ["tcp"], "observation_semantics": "wazuh-alert-only",
               "scope": "experimental-wazuh-shadow", "calibration_rows": len(scorer.backend.reference),
               "normalization": "held-out-reference-midrank-ecdf"})
    write_json(path / "calibration.json", scorer.backend.reference)
    write_json(path / "sha256.json", {name: digest(path / name) for name in sorted(FILES)})


def load_quality(path, *, hybrid, trust=False):
    if not trust:
        raise ValueError("trusted local artifact approval required before deserialization")
    meta, reference = read_bundle(path)
    projection = validate_projection(meta)
    if hybrid != meta["hybrid"]:
        raise ValueError("quality bundle hybrid mismatch")
    model = joblib.load(path / "forest.joblib")
    if type(model) is not IsolationForest or model.n_jobs != 1 or model.n_features_in_ != len(projection.names):
        raise ValueError("quality estimator incompatible with contract")
    backend = DomainScorer(NETWORK, "context", meta["version"], model, reference)
    return ProjectedScorer(projection, backend), meta, digest(path / "sha256.json")

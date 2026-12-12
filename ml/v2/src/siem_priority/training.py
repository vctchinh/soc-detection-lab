"""Unfitted candidate definitions. Training belongs to a later checkpoint."""
from dataclasses import dataclass

from siem_ml.estimators import make_estimator
from siem_ml.preprocessing import Preprocessor

from .features import FeatureContract, SCHEMAS


@dataclass(frozen=True)
class Candidate:
    name: str
    contract: FeatureContract

    def new_unfitted(self):
        model, scale = make_estimator("logistic", {
            "solver": "lbfgs", "C": 0.2, "max_iter": 500, "class_weight": "balanced",
        }, seed=1729, threads=1)
        return Preprocessor(self.contract, scale), model


CANDIDATES = tuple(Candidate("logistic_" + name, contract) for name, contract in SCHEMAS.items())


def readiness(manifest):
    support = manifest.support()
    return {
        "status": "BLOCKED",
        "min_groups_per_class_per_split": 3,
        "support": support,
        "group_floor_met": all(n >= 3 for labels in support.values() for n in labels.values()),
        "fit_enabled": False,
        "test_release_enabled": False,
        "candidates": {candidate.name: candidate.contract.version for candidate in CANDIDATES},
    }

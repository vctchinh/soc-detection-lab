"""Validation-only percentile calibration. Scores are not attack probabilities."""
from dataclasses import dataclass
import math


def finite(values):
    values = [float(v) for v in values]
    if not values or not all(math.isfinite(v) for v in values):
        raise ValueError("expected nonempty finite scores")
    return values


@dataclass(frozen=True)
class PercentileScale:
    low: float
    high: float

    def __post_init__(self):
        if not all(math.isfinite(v) for v in (self.low, self.high)) or self.high <= self.low:
            raise ValueError("degenerate validation scale")

    @classmethod
    def fit(cls, raw, *, split, execute_training=False):
        if not execute_training:
            raise PermissionError("calibration requires --execute-training approval")
        if split != "validation":
            raise ValueError("percentiles must use validation only")
        import numpy as np
        lo, hi = np.percentile(finite(raw), [1, 99])
        return cls(float(lo), float(hi))

    def transform(self, raw):
        return [max(0., min(100., 100 * (v - self.low) / (self.high - self.low))) for v in finite(raw)]


def raw_scores(bundle, rows):
    from .train import matrix
    return -bundle["model"].score_samples(bundle["preprocessor"].transform(matrix(rows)))


def score(bundle, rows):
    return bundle["scale"].transform(raw_scores(bundle, rows))

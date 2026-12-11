"""Percentile calibration from a declared, pre-sampled population."""
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from math import isfinite

from ..score import finite


@dataclass(frozen=True)
class AnomalyScale:
    ordered: tuple
    population: str
    split: str
    smoke_only: bool

    def __post_init__(self):
        if (self.split, self.smoke_only) not in (("train", True), ("validation", False)):
            raise ValueError("scale requires train smoke or validation calibration; test is forbidden")
        if not self.population or not self.ordered or any(not isfinite(v) for v in self.ordered):
            raise ValueError("expected a named finite calibration population")
        if any(a > b for a, b in zip(self.ordered, self.ordered[1:])):
            raise ValueError("calibration scores must be sorted")

    @classmethod
    def fit(cls, raw, *, split, population, smoke_only=False):
        return cls(tuple(sorted(finite(raw))), population, split, smoke_only)

    def score(self, value):
        if not isfinite(value):
            raise ValueError("expected finite anomaly score")
        lo = bisect_left(self.ordered, value)
        hi = bisect_right(self.ordered, value)
        return 50 * (lo + hi) / len(self.ordered)

    def transform(self, raw):
        return [self.score(value) for value in raw]

    def continuous_score(self, value):
        """Interpolate between empirical mid-ranks; preserve exact ties and tails."""
        if not isfinite(value):
            raise ValueError("expected finite anomaly score")
        lo = bisect_left(self.ordered, value)
        if lo == 0 and value < self.ordered[0]:
            return 0.0
        if lo == len(self.ordered):
            return 100.0
        hi = bisect_right(self.ordered, value, lo)
        if hi > lo:
            return 50 * (lo + hi) / len(self.ordered)
        below, above = self.ordered[lo - 1], self.ordered[lo]
        a = bisect_left(self.ordered, below, 0, lo)
        b = bisect_right(self.ordered, above, lo)
        weight = (value - below) / (above - below)
        return 50 * ((1 - weight) * (a + lo) + weight * (lo + b)) / len(self.ordered)

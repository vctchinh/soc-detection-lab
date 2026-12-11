"""Weak attack-window membership; outside is unannotated, never verified benign."""
from siem_ml.datasets import Intervals


class Episodes:
    def __init__(self, path):
        self.intervals = Intervals(path)
        self.ground_truth = {}
        for row in self.intervals.episodes.values():
            key = self.identity(row["scenario"], row["attack"])
            self.ground_truth[key] = dict(scenario=row["scenario"], phase=row["attack"])

    @staticmethod
    def identity(scenario, phase):
        return (scenario, phase)

    def at(self, scenario, clock):
        if scenario not in self.intervals.rows:
            raise ValueError("scenario absent from labels.csv: " + scenario)
        index = self.intervals.at(scenario, clock)
        return self.intervals.episodes[index]["attack"] if index else "outside_window"

    def ids(self, scenarios):
        return {key for key in self.ground_truth if key[0] in scenarios}

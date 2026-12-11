"""Isolation Forest over the explicit behavioral feature contract."""
import math

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction import DictVectorizer
from threadpoolctl import threadpool_limits

from .engine import BehaviorEngine
from .features import FEATURE_SETS, STATUS_VALUES

CATEGORIES = {
    "source_kind": ("native", "suricata_eve"),
    "direction": ("inbound", "outbound", "internal", "external", "n/a"),
    **dict.fromkeys(("host_status", "src_status", "pair_status"), STATUS_VALUES),
}
ISOLATION_FOREST = dict(n_estimators=200, max_samples=256, contamination="auto",
                        random_state=1729, n_jobs=1)


def _validate(vector, feature_set):
    cats, nums = FEATURE_SETS[feature_set]
    if vector.keys() != set(cats + nums):
        raise ValueError("behavioral vector does not match feature contract")
    if any(vector[key] not in CATEGORIES[key] for key in cats):
        raise ValueError("invalid behavioral category")
    if any(not isinstance(vector[key], (int, float)) or not math.isfinite(vector[key]) for key in nums):
        raise ValueError("invalid behavioral number")


def fit_behavior(vectors, *, feature_set, seed=ISOLATION_FOREST["random_state"], sampler_config=None):
    vectors = list(vectors)
    if not vectors:
        raise ValueError("need behavioral vectors to fit")
    for vector in vectors:
        _validate(vector, feature_set)
    preprocessor = DictVectorizer(dtype=np.float32)
    options = ISOLATION_FOREST | dict(max_samples=min(ISOLATION_FOREST["max_samples"], len(vectors)),
                                      random_state=seed)
    model = IsolationForest(**options)
    with threadpool_limits(limits=1):
        model.fit(preprocessor.fit_transform(vectors))
    return dict(preprocessor=preprocessor, model=model, feature_set=feature_set,
                columns=preprocessor.get_feature_names_out().tolist(),
                engine_version=BehaviorEngine.VERSION, sampler_config=dict(sampler_config or {}))


def raw_anomaly(bundle, vectors):
    vectors = list(vectors)
    for vector in vectors:
        _validate(vector, bundle["feature_set"])
    with threadpool_limits(limits=1):
        return -bundle["model"].score_samples(bundle["preprocessor"].transform(vectors))


def fit_normal_only_control(labeled_vectors, **kwargs):
    """Descriptive control only. Inputs use the same causal replay as the main fit."""
    bundle = fit_behavior((vector for vector, phase in labeled_vectors if phase == "outside_window"), **kwargs)
    return bundle | {"variant": "control_normal_only"}


class SingleAlertScorer:
    """Evaluate fitted trees for one alert without invoking sklearn's batch setup."""

    def __init__(self, bundle):
        self.feature_set = bundle["feature_set"]
        self.vocabulary = bundle["preprocessor"].vocabulary_
        model = bundle["model"]
        trees = [estimator.tree_ for estimator in model.estimators_]
        self.tree_index = np.arange(len(trees))
        self.depth = max(tree.max_depth for tree in trees)
        shape = len(trees), max(tree.node_count for tree in trees)
        self.left = np.zeros(shape, dtype=np.int32)
        self.right = np.zeros(shape, dtype=np.int32)
        self.feature = np.zeros(shape, dtype=np.int32)
        self.threshold = np.zeros(shape)
        self.path_length = np.zeros(shape)
        for i, (tree, features) in enumerate(zip(trees, model.estimators_features_)):
            nodes = np.arange(tree.node_count)
            leaf = tree.children_left < 0
            self.left[i, nodes] = np.where(leaf, nodes, tree.children_left)
            self.right[i, nodes] = np.where(leaf, nodes, tree.children_right)
            self.feature[i, nodes] = features[np.maximum(tree.feature, 0)]
            self.threshold[i, nodes] = tree.threshold
            self.path_length[i, nodes] = tree.compute_node_depths() - 1 + self._average_path(tree.n_node_samples)
        self.denominator = len(trees) * self._average_path(np.array([model.max_samples_]))[0]

    @staticmethod
    def _average_path(size):
        result = np.zeros_like(size, dtype=float)
        result[size == 2] = 1
        n = size[size > 2]
        result[size > 2] = 2 * (np.log(n - 1) + np.euler_gamma) - 2 * (n - 1) / n
        return result

    def __call__(self, vector):
        _validate(vector, self.feature_set)
        values = np.zeros(len(self.vocabulary), dtype=np.float32)
        for key, value in vector.items():
            if isinstance(value, str):
                index = self.vocabulary.get(f"{key}={value}")
                if index is not None:
                    values[index] = 1
            else:
                values[self.vocabulary[key]] = value
        nodes = np.zeros_like(self.tree_index)
        for _ in range(self.depth):
            locations = self.tree_index, nodes
            nodes = np.where(values[self.feature[locations]] <= self.threshold[locations],
                             self.left[locations], self.right[locations])
        if not self.denominator:
            return 0.5
        depth = np.add.accumulate(self.path_length[self.tree_index, nodes])[-1]
        return float(2 ** (-depth / self.denominator))

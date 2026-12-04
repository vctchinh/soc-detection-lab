"""Future validation/test metrics. This module never fits an estimator."""
import time

import numpy as np
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix,
                             log_loss, precision_recall_fscore_support)

from .common import CLASSES

IDS = np.arange(len(CLASSES))


def aligned_scores(estimator, matrix):
    classes = np.asarray(estimator.classes_)
    if classes.shape != IDS.shape or not np.array_equal(np.sort(classes), IDS):
        raise ValueError("Estimator class mapping mismatch")
    probabilities = np.asarray(estimator.predict_proba(matrix))[:, np.argsort(classes)]
    if (probabilities.shape != (matrix.shape[0], len(CLASSES)) or not np.isfinite(probabilities).all()
            or (probabilities < 0).any() or not np.allclose(probabilities.sum(axis=1), 1)):
        raise ValueError("Invalid probability matrix")
    return probabilities


def binary_counts(y, scores, threshold):
    positive = y != 0
    predicted = scores >= threshold
    tp = int(np.count_nonzero(positive & predicted))
    fp = int(np.count_nonzero(~positive & predicted))
    tn = int(np.count_nonzero(~positive & ~predicted))
    fn = int(np.count_nonzero(positive & ~predicted))
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "fpr": fp / (fp + tn) if fp + tn else None}


def choose_threshold(y, scores):
    def rank(threshold):
        result = binary_counts(y, scores, threshold)
        if result["recall"] is None or result["fpr"] is None:
            raise ValueError("Validation requires both binary classes")
        return result["recall"] - result["fpr"], -result["fpr"], threshold
    return max((i / 100 for i in range(1, 100)), key=rank)


def metrics(y, probability, threshold):
    if not len(y):
        return {"n": 0, "reason": "empty_slice"}
    predictions = probability.argmax(axis=1)
    precision, recall, f1, n = precision_recall_fscore_support(y, predictions, labels=IDS, zero_division=0)
    actual = y[:, None] == IDS
    aps = [float(average_precision_score(actual[:, i], probability[:, i]))
           if 0 < n[i] < len(y) else None for i in IDS]
    matrix = confusion_matrix(y, predictions, labels=IDS)
    denom = matrix.sum(axis=1, keepdims=True)
    normalized = np.divide(matrix, denom, where=denom != 0, out=np.zeros_like(matrix, dtype=float))
    attack = 1 - probability[:, 0]
    binary = binary_counts(y, attack, threshold)
    binary["ap"] = float(average_precision_score(y != 0, attack)) if 0 < np.count_nonzero(y) < len(y) else None
    binary["brier"] = float(np.mean(((y != 0) - attack) ** 2))
    return {"n": len(y), "accuracy": float(accuracy_score(y, predictions)), "macro_precision": float(precision.mean()),
            "macro_recall": float(recall.mean()), "macro_f1": float(f1.mean()), "weighted_f1": float(np.average(f1, weights=n)),
            "log_loss": float(log_loss(y, probability, labels=IDS)), "binary": binary,
            "macro_ap_supported_only": float(np.mean([v for v in aps if v is not None])) if any(
                v is not None for v in aps) else None,
            "per_class": {k: {"precision": float(precision[i]), "recall": float(recall[i]), "f1": float(f1[i]),
                              "support": int(n[i]), "ap": aps[i]} for i, k in enumerate(CLASSES)},
            "confusion": matrix.tolist(), "confusion_normalized": normalized.tolist()}


def slices(y, probabilities, threshold, seen):
    return {"full": metrics(y, probabilities, threshold), "seen": metrics(y[seen], probabilities[seen], threshold),
            "unseen": metrics(y[~seen], probabilities[~seen], threshold)}


def latency(contract, preprocessor, estimator, raw_table):
    results = {}
    for size in (1, 128, 512):
        count = min(size, len(next(iter(raw_table.values()))))
        batch = {k: v[:count] for k, v in raw_table.items()}

        def call():
            return aligned_scores(estimator, preprocessor.transform(contract.transform(batch)))

        for _ in range(3):
            call()
        elapsed = []
        for _ in range(20):
            start = time.perf_counter()
            call()
            elapsed.append(time.perf_counter() - start)
        results[str(size)] = {"actual_batch": count, "repetitions": len(elapsed),
                              "p50_ms": float(np.quantile(elapsed, .50) * 1000),
                              "p95_ms": float(np.quantile(elapsed, .95) * 1000),
                              "rows_per_second": count * len(elapsed) / sum(elapsed)}
    return results

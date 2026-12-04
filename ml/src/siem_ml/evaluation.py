"""Target-aware multiclass metrics and validation-only abstention."""
from collections import Counter

import numpy as np
from sklearn.metrics import average_precision_score, confusion_matrix


def aligned_scores(estimator, matrix, count):
    class_ids = np.asarray(estimator.classes_, dtype=int)
    if sorted(class_ids.tolist()) != list(range(count)):
        raise ValueError("Estimator does not cover the frozen taxonomy")
    scores = estimator.predict_proba(matrix)[:, np.argsort(class_ids)]
    if not np.isfinite(scores).all() or not np.allclose(scores.sum(axis=1), 1, atol=1e-6):
        raise ValueError("Invalid multiclass probabilities")
    return scores


def choose_threshold(truth, scores):
    confidence = scores.max(axis=1)
    correct = scores.argmax(axis=1) == truth
    choices = []
    for threshold in (0, .3, .4, .5, .6, .7, .8, .9):
        keep = confidence >= threshold
        if keep.mean() >= .80:
            choices.append((float(correct[keep].mean()), float(keep.mean()), threshold))
    return max(choices)[-1]


def metrics(truth, scores, names, threshold, *, average_precision=True):
    if not len(truth):
        return {"rows": 0}
    count = len(names)
    pred = scores.argmax(axis=1)
    conf = confusion_matrix(truth, pred, labels=np.arange(count))
    support = conf.sum(axis=1)
    reported = conf.sum(axis=0)
    tp = conf.diagonal()
    precision = np.divide(tp, reported, out=np.zeros(count), where=reported > 0)
    recall = np.divide(tp, support, out=np.zeros(count), where=support > 0)
    f1 = np.divide(2 * precision * recall, precision + recall, out=np.zeros(count),
                   where=precision + recall > 0)
    present = support > 0
    top = scores.max(axis=1)
    correct = truth == pred
    accept = top >= threshold
    groups = np.minimum((top * 10).astype(int), 9)
    selected = scores[np.arange(len(truth)), truth]
    ece = sum(float(mask.mean()) * abs(float(top[mask].mean()) - float(correct[mask].mean()))
              for group in range(10) if (mask := groups == group).any())
    per_class = {}
    for i, name in enumerate(names):
        ap = None
        if average_precision and 0 < support[i] < len(truth):
            ap = float(average_precision_score(truth == i, scores[:, i]))
        per_class[name] = {"support": int(support[i]), "precision": float(precision[i]) if present[i] else None,
                           "recall": float(recall[i]) if present[i] else None,
                           "f1": float(f1[i]) if present[i] else None, "average_precision": ap}
    return {
        "rows": len(truth), "macro_f1": float(f1[present].mean()),
        "balanced_accuracy": float(recall[present].mean()), "weighted_f1": float(f1 @ support / len(truth)),
        "accuracy": float(correct.mean()), "log_loss": float(-np.log(np.clip(selected, 1e-15, 1)).mean()),
        "multiclass_brier": float((np.square(scores).sum(axis=1) - 2 * selected + 1).mean()),
        "ece_top_label_10_bins": ece, "coverage": float(accept.mean()),
        "accuracy_on_accepted": float(correct[accept].mean()) if accept.any() else None,
        "confidence_threshold": threshold, "per_class": per_class, "confusion_matrix": conf.tolist(),
    }


def score_partition(cache, scenarios, taxonomy, estimator, prep, contract, templates):
    truth, probs, provenance, background = [], [], [], Counter()
    for index, scenario in enumerate(scenarios):
        table = cache.rows(scenario)
        for start in range(0, len(table), 8192):
            rows = table[start:start + 8192]
            labels = taxonomy.labels(rows)
            keep = labels >= 0
            if not keep.any():
                continue
            valid = rows[keep]
            columns = cache.columns(valid, contract)
            scores = aligned_scores(estimator, prep.transform(columns), len(taxonomy.classes))
            truth.append(labels[keep])
            probs.append(scores)
            provenance.append(np.rec.fromarrays(
                [np.full(len(valid), index, dtype=np.uint8), valid["episode"], valid["template"],
                 np.isin(valid["template"], templates)], names="scenario,episode,template,seen"))
        # Outside is a separate unlabeled distribution. All applicable rows
        # contribute irrespective of their positions in the stream.
        if taxonomy.kind == "interval":
            for start in range(0, len(table), 8192):
                rows = table[start:start + 8192]
                outside = rows[rows["episode"] == 0]
                if not len(outside):
                    continue
                scores = aligned_scores(estimator, prep.transform(cache.columns(outside, contract)), len(taxonomy.classes))
                background["rows"] += len(scores)
                background["sum_max_score"] += float(scores.max(axis=1).sum())
                for i, count in enumerate(np.bincount(scores.argmax(axis=1), minlength=len(taxonomy.classes))):
                    background[taxonomy.classes[i]] += int(count)
    return np.concatenate(truth), np.concatenate(probs), np.concatenate(provenance), background


def summarize(scored, scenarios, classes, threshold, *, slices=False):
    truth, scores, provenance, background = scored
    report = {"full": metrics(truth, scores, classes, threshold)}
    if background:
        report["outside_window_unlabeled"] = {
            "rows": background["rows"], "mean_max_conditional_score": background["sum_max_score"] / background["rows"],
            "predicted_groups": {c: background[c] for c in classes},
        }
    if not slices:
        return report
    report["scenario"] = {
        s: metrics(truth[mask], scores[mask], classes, threshold, average_precision=False)
        for i, s in enumerate(scenarios) if (mask := provenance["scenario"] == i).any()
    }
    report["episode"] = {}
    for episode in np.unique(provenance["episode"]):
        mask = provenance["episode"] == episode
        report["episode"][str(int(episode))] = metrics(truth[mask], scores[mask], classes, threshold,
                                                      average_precision=False)
    report["alert_types"] = {}
    for name, mask in (("seen", provenance["seen"]), ("unseen", ~provenance["seen"])):
        report["alert_types"][name] = metrics(truth[mask], scores[mask], classes, threshold, average_precision=False)
    return report

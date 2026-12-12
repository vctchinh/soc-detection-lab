"""Measure feature conflicts on Development only, before fitting any encoder."""
from collections import defaultdict
from pathlib import Path
import sys

import numpy as np

import semantic as sem
from study import DEVELOPMENT, MODES, Dataset, load_target, write_csv

PAIRS = (("annotation", "dirb", "wpscan"),
         ("interval", "credential_activity", "privilege_change"),
         ("interval", "network_service_recon", "web_recon"))


def codes(data, scenario, ids, column):
    if column in sem.COLUMNS:
        return data.semantic[scenario][column][ids]
    return data.rows[scenario][column][ids]


def pack_vector(data, scenario, ids, columns):
    """Two fixed hash lanes for equality of the untransformed numeric/cache codes."""
    a = np.full(len(ids), 0x2498A9477A132173, dtype=np.uint64)
    b = np.full(len(ids), 0x6DCB39B929AE4553, dtype=np.uint64)
    for column in columns:
        x = codes(data, scenario, ids, column)
        v = x.view(np.uint32).astype(np.uint64) if x.dtype.kind == "f" else x.astype(np.uint64)
        a ^= v
        a *= np.uint64(0x100000001B3)
        b ^= v + np.uint64(0x9E3779B97F4A7C15) + (b << np.uint64(6)) + (b >> np.uint64(2))
    return np.rec.fromarrays((a, b), names="a,b")


def overlap(values, labels):
    _, inverse = np.unique(values, return_inverse=True)
    first = np.bincount(inverse[labels == 0], minlength=inverse.max()+1)
    second = np.bincount(inverse[labels == 1], minlength=inverse.max()+1)
    shared = (first > 0) & (second > 0)
    return {"rows_first": int(first.sum()), "rows_second": int(second.sum()),
            "unique_groups": len(first), "shared_groups": int(shared.sum()),
            "first_rows_in_shared_groups": int(first[shared].sum()),
            "second_rows_in_shared_groups": int(second[shared].sum()),
            "first_share_in_conflict": float(first[shared].sum()/first.sum()) if first.sum() else None,
            "second_share_in_conflict": float(second[shared].sum()/second.sum()) if second.sum() else None,
            "empirical_min_errors_for_pair": int(np.minimum(first, second).sum())}


def discretize(values, column):
    if column in sem.CAT:
        return values
    if column == "sem_history_failure_ratio":
        return np.where(values < 0, 0, np.minimum(5, (values * 5).astype(int)) + 1)
    return np.where(values < 0, 0, np.floor(np.log2(1 + np.maximum(values, 0))) + 1).astype(int)


def total_variation(values, labels):
    if not np.any(labels == 0) or not np.any(labels == 1):
        return None
    a, b = (np.bincount(values[labels == i], minlength=int(values.max()) + 1) for i in (0, 1))
    return float(.5 * np.abs(a / a.sum() - b / b.sum()).sum())


def main(out):
    data = Dataset(out, DEVELOPMENT)
    targets = {k: load_target(data, k) for k in ("annotation", "interval")}
    overlaps, examples, associations = [], [], []
    for kind, first, second in PAIRS:
        target = targets[kind]
        a, b = [target.classes.index(label) for label in (first, second)]
        prefix = {"target": kind, "class_a": first, "class_b": second}
        eligible = {}
        template_overlap = {}
        for scenario in DEVELOPMENT:
            y = target.labels[scenario]
            ids = np.flatnonzero((y == a) | (y == b))
            labels = (y[ids] == b).astype(np.uint8)
            templates = data.rows[scenario]["template"][ids]
            common = np.intersect1d(templates[labels == 0], templates[labels == 1])
            eligible[scenario] = ids, labels, np.isin(templates, common)
            template_overlap[scenario] = templates
            for template in common:
                mask = templates == template
                examples.append(prefix | {"scenario": scenario, "template": data.cache.vocab["template"][template],
                                          "a": int(np.count_nonzero(mask & (labels == 0))),
                                          "b": int(np.count_nonzero(mask & (labels == 1)))})
        labels = np.concatenate([value[1] for value in eligible.values()])
        overlaps.append(prefix | {"representation": "alert_template", "scenario": "development"} |
                        overlap(np.concatenate(list(template_overlap.values())), labels))
        for v in MODES:
            contract = sem.contract(v, target.original)
            vectors = {}
            for s, (pos, y, _) in eligible.items():
                if len(pos):
                    vectors[s] = pack_vector(data, s, pos, contract.columns)
                    overlaps.append(prefix | {"representation": v, "scenario": s} | overlap(vectors[s], y))
            overlaps.append(prefix | {"representation": v, "scenario": "development"} |
                            overlap(np.concatenate(list(vectors.values())), labels))
        per_feature = defaultdict(list)
        for name in sem.COLUMNS:
            for s, (idx, y, shared) in eligible.items():
                values = discretize(codes(data, s, idx, name), name)
                tv = total_variation(values, y)
                if tv is None:
                    continue
                matched = total_variation(values[shared], y[shared])
                per_feature[name].append((tv, matched))
                associations.append(prefix | {"feature": name, "scenario": s, "total_variation": tv,
                                               "shared_template_total_variation": matched, "scenario_support": 1})
        for name, scores in per_feature.items():
            same = [x[1] for x in scores if x[1] is not None]
            associations.append(prefix | {"feature": name, "scenario": "development_scenario_mean",
                                            "total_variation": float(np.mean([x[0] for x in scores])),
                                            "shared_template_total_variation": float(np.mean(same)) if same else None,
                                            "scenario_support": len(scores)})
        print(f"Measured feature conflicts on {kind} {first}/{second}: {len(labels):,} development alerts", flush=True)
    write_csv(out / "feature_vector_overlap.csv", overlaps)
    write_csv(out / "template_label_conflicts.csv", examples)
    write_csv(out / "feature_separability.csv", associations)


if __name__ == "__main__":
    main(Path(sys.argv[1]))

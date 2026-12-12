"""Inventory pinned AIT-ADS and rank complete scenario assignments by support."""
from collections import Counter
import csv
from itertools import combinations

import numpy as np

from siem_ml.alerts import classify, object_or_empty, original_clock
from siem_ml.common import write_json
from siem_ml.datasets import Annotation, Intervals, _records
from siem_ml.splitting import check_overlap, validate_split

TARGET = {"train": .70, "validation": .15, "test": .15}


def write_csv(path, names, rows):
    with path.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(names)
        writer.writerows(rows)


def raw_counts(root, cache):
    intervals = Intervals(root / "labels.csv")
    result = {}
    for scenario, entry in sorted(cache.info["dataset"]["annotations"]["files"].items()):
        counts = Counter()
        with (root / entry["path"]).open("rb") as stream:
            annotation = Annotation(stream, entry["path"], entry["rows"])
            for scope in ("wazuh", "aminer"):
                source_file = root / "ait_ads" / f"{scenario}_{scope}.json"
                for ordinal, obj, _ in _records(source_file):
                    data = object_or_empty(obj.get("data"))
                    source = classify(obj, data)
                    clock = (obj["LogData"]["DetectionTimestamp"][-1] if scope == "aminer"
                             else original_clock(obj, data)[0])
                    event, _ = annotation.consume(obj, scope, clock, ordinal)
                    counts[source, intervals.at(scenario, clock), event] += 1
            annotation.finish()
        manifest = cache.info["scenarios"][scenario]["counts"]
        for source in {key[0] for key in counts}:
            if sum(n for (src, _, _), n in counts.items() if src == source) != manifest[f"input:{source}"]:
                raise ValueError(f"Input source totals differ for {scenario}/{source}")
            if sum(n for (src, _, ann), n in counts.items() if src == source and ann != "-") != manifest[f"annotated:{source}"]:
                raise ValueError(f"Input annotation totals differ for {scenario}/{source}")
        print(f"Audited raw {scenario}: {sum(counts.values()):,} alerts", flush=True)
        result[scenario] = counts
    return result


def canonical_counts(cache, scenario):
    rows = cache.rows(scenario)
    # Encode the three dimensions in an integer so only distinct combinations are decoded.
    annotations = len(cache.vocab["annotation"])
    episodes = max(map(int, cache.info["episodes"])) + 1
    keys = ((rows["source"].astype(np.int64) * episodes + rows["episode"])
            * annotations + rows["annotation"])
    counts = Counter()
    for key, n in enumerate(np.bincount(keys)):
        if n:
            src_ep, ann = divmod(key, annotations)
            src, ep = divmod(src_ep, episodes)
            counts[str(cache.vocab["source"][src]), ep, str(cache.vocab["annotation"][ann])] = int(n)
    manifest = cache.info["scenarios"][scenario]["counts"]
    for source in {key[0] for key in counts}:
        if sum(n for (src, _, _), n in counts.items() if src == source) != manifest[f"retained:{source}"]:
            raise ValueError(f"Canonical source totals differ for {scenario}/{source}")
    return counts


def inventory(cache, taxonomies, raw, out):
    episodes = cache.info["episodes"]
    write_csv(out / "episodes.csv", ("episode_id", "scenario", "phase", "start_epoch", "end_epoch"),
              ((ep, meta["scenario"], meta["attack"], meta["start"], meta["end"])
               for ep, meta in sorted(episodes.items(), key=lambda item: int(item[0]))))
    detailed = Counter()
    for scenario, counts in raw.items():
        canonical = canonical_counts(cache, scenario)
        for stage, distribution in (("raw", counts), ("canonical", canonical)):
            for (source, ep, annotation), n in distribution.items():
                if ep and episodes[str(ep)]["scenario"] != scenario:
                    raise ValueError(f"Episode {ep} crosses scenario boundaries")
                phase = episodes[str(ep)]["attack"] if ep else "__outside_window__"
                for kind, taxonomy in taxonomies.items():
                    raw_label = phase if kind == "interval" else annotation
                    reverse = {label: name for name, labels in taxonomy.policy["groups"].items() for label in labels}
                    unassigned = ("__outside_window__" if kind == "interval" and not ep else
                                  "__unannotated__" if kind == "annotation" and annotation == "-" else
                                  "__unmapped__")
                    label = reverse.get(raw_label, unassigned)
                    detailed[stage, kind, scenario, ep, source, label, raw_label] += n
    write_csv(out / "inventory.csv", ("stage", "target", "scenario", "episode_id", "source", "class",
                                      "raw_label", "rows"),
              ((*key, n) for key, n in sorted(detailed.items())))
    summary = Counter()
    for (stage, kind, scenario, _, source, label, _), n in detailed.items():
        summary[stage, kind, scenario, source, label] += n
    write_csv(out / "inventory_by_scenario_source.csv", ("stage", "target", "scenario", "source", "class", "rows"),
              ((*key, n) for key, n in sorted(summary.items())))


def role_stats(counts, scenarios):
    by_role = {}
    for kind, by_scenario in counts.items():
        matrix = np.asarray([by_scenario[s] for s in scenarios])
        by_role[kind] = {"rows": matrix.sum(axis=0).tolist(),
                         "scenarios_with_class": (matrix > 0).sum(axis=0).tolist()}
    return by_role


def rank_development_split(train, validation, counts):
    train_stats, val_stats = role_stats(counts, train), role_stats(counts, validation)
    missing = weak_train = weak_validation = one_validation = 0
    class_distances, row_distances = [], []
    desired = TARGET["validation"] / (TARGET["train"] + TARGET["validation"])
    for kind in counts:
        tr, va = train_stats[kind], val_stats[kind]
        tr_n, va_n = np.asarray(tr["rows"]), np.asarray(va["rows"])
        tr_g, va_g = np.asarray(tr["scenarios_with_class"]), np.asarray(va["scenarios_with_class"])
        missing += np.count_nonzero(tr_n == 0) + np.count_nonzero(va_n == 0)
        weak_train += np.count_nonzero((tr_n < 15) | (tr_g < 3))
        weak_validation += np.count_nonzero(va_n < 2)
        one_validation += np.count_nonzero(va_g < 2)
        class_distances.extend(abs(va_n / (tr_n + va_n) - desired))
        row_distances.append(abs(va_n.sum() / (tr_n + va_n).sum() - desired))
    return (int(missing), int(weak_train), int(weak_validation), int(one_validation),
            float(np.mean(class_distances)), float(np.mean(row_distances)))


def split_search(cache, taxonomies, original, out):
    universe = sorted(cache.info["scenarios"])
    validate_split(universe, original)
    dev = sorted(original["train"] + original["validation"])
    counts = {kind: {} for kind in taxonomies}
    for kind, taxonomy in taxonomies.items():
        for scenario in universe:
            y = taxonomy.labels(cache.rows(scenario))
            counts[kind][scenario] = np.bincount(y[y >= 0], minlength=len(taxonomy.classes)).tolist()
    scores = []
    for size in range(1, len(dev) - 2):
        for validation in combinations(dev, size):
            train = sorted(set(dev) - set(validation))
            validation = list(validation)
            rank = rank_development_split(train, validation, counts)
            scores.append((rank, validation, train))
    scores.sort()
    keys = ("missing_class_cells", "weak_train_cells", "weak_validation_cells", "single_scenario_validation_cells",
            "mean_class_share_error_dev", "mean_eligible_row_share_error_dev")
    test = original["test"]
    options = []
    for score, validation, train in scores:
        split = {"train": train, "validation": validation, "test": test}
        stats = {r: role_stats(counts, v) for r, v in split.items()}
        share = {kind: {r: sum(stats[r][kind]["rows"]) / sum(map(sum, rows.values()))
                        for r in split} for kind, rows in counts.items()}
        options.append({"split": split, "shape": f"{len(train)}/{len(validation)}/{len(test)}",
                        "score": dict(zip(keys, score, strict=True)), "support": stats, "row_share": share,
                        "original": split == original})
    reps = {f"best_{size}": next(row for row in options if len(row["split"]["validation"]) == size)
            for size in (1, 2, 3)}
    revised = next(row for row in options if not row["original"] and not any(list(row["score"].values())[:3]))
    representatives = {"original": next(row for row in options if row["original"]), **reps, "revised": revised}
    # This census describes the eight-scenario dataset. Its test labels and
    # assignments are never inputs to the fixed-holdout development ranking.
    census = {}
    for n_train in range(3, len(universe) - 1):
        for train in combinations(universe, n_train):
            remaining = sorted(set(universe) - set(train))
            for n_val in range(1, len(remaining)):
                for val in combinations(remaining, n_val):
                    tst = sorted(set(remaining) - set(val))
                    shape = f"{n_train}/{n_val}/{len(tst)}"
                    tally = census.setdefault(shape, Counter())
                    tally["assignments"] += 1
                    roles = [role_stats(counts, group) for group in (train, val, tst)]
                    if all(min(stats["rows"]) > 0 for role in roles for stats in role.values()):
                        tally["all_classes_in_every_role"] += 1
                    quotas = ((3, 15), (1, 2), (2, 4))
                    if all(min(v["rows"]) >= n and min(v["scenarios_with_class"]) >= g
                           for role, (g, n) in zip(roles, quotas, strict=True) for v in role.values()):
                        tally["passes_legacy_support_gate"] += 1
    result = {"target_row_share": TARGET, "class_order": {k: t.classes for k, t in taxonomies.items()},
              "development": dev, "fixed_test": test, "development_rank_order": keys,
              "census_all_scenarios_descriptive_only": {s: {k: tally[k] for k in
                    ("assignments", "all_classes_in_every_role", "passes_legacy_support_gate")}
                    for s, tally in census.items()},
              "canonical_cross_scenario_overlap": check_overlap(cache, universe),
              "per_scenario_class_counts": counts, "representatives": representatives, "options": options}
    write_json(out / "split_search.json", result)
    return result

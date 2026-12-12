"""Export reproducible comparison tables and figures for the locked study."""
from pathlib import Path
import sys

import numpy as np

import semantic as sem
from siem_ml.common import read_json, write_json
from siem_ml.datasets import Cache
from study import CACHE, configure_vendor, protected_hashes, write_csv


def table_rows(out):
    data = {kind: {key: read_json(out / kind / f"{key}.json")
                   for key in ("development", "regression", "selection_lock")} for kind in ("annotation", "interval")}
    local = read_json(out / "local_evaluation.json")["metrics"]
    ablation, comparison, classes, matrices, reliability, importance = [], [], [], [], [], []

    def append_public(kind, stage, name, value, order):
        for scenario, m in list(value["by_scenario"].items()) + [("pooled", value["pooled"])]:
            prefix = {"target": kind, "stage": stage, "model": name, "scenario": scenario}
            score = {k: m[k] for k in ("rows", "macro_f1", "balanced_accuracy", "accuracy", "log_loss",
                                      "multiclass_brier", "ece_top_label_10_bins", "coverage",
                                      "accuracy_on_accepted", "accepted_recall", "confidence_threshold")}
            if scenario == "pooled":
                score["mean_scenario_macro_f1"] = value["mean_scenario_macro_f1"]
                score["mean_scenario_balanced_accuracy"] = value["mean_scenario_balanced_accuracy"]
            comparison.append(prefix | score)
            for k, item in m["per_class"].items():
                classes.append(prefix | {"class": k, "top_1_recall": item["recall"]} | item)
            for i, actual in enumerate(order):
                for j, predicted in enumerate(order):
                    matrices.append(prefix | {"true": actual, "predicted": predicted,
                                              "rows": m["confusion_matrix"][i][j]})
            for row in m["reliability"]:
                reliability.append(prefix | row)

    for kind, files in data.items():
        trials = files["development"]["trials"]
        names = files["selection_lock"]
        regression = files["regression"]
        order = regression["classes"]
        baseline = {r["algorithm"]: r for r in trials if r["variant"] == "A"}
        for trial in trials:
            name, algo, variant = (trial[k] for k in ("id", "algorithm", "variant"))
            cv, control = trial["cv"], baseline[algo]["cv"]
            row = {"target": kind, "variant": variant, "algorithm": algo, "model": name,
                   "selected_semantic": name == names["best_semantic"],
                   "macro_f1_mean_scenario": cv["mean_scenario_macro_f1"],
                   "macro_f1_pooled": cv["pooled"]["macro_f1"],
                   "balanced_accuracy_mean_scenario": cv["mean_scenario_balanced_accuracy"],
                   "delta_mean_scenario_macro_f1_vs_A": cv["mean_scenario_macro_f1"] - control["mean_scenario_macro_f1"],
                   "elapsed_seconds": trial["seconds"]}
            ablation.append(row)
            append_public(kind, "group_cv", name, cv, order)
        append_public(kind, "group_cv_cross_calibrated", names["best_semantic"],
                      files["development"]["calibration"]["cross_calibrated_at_frozen_threshold"], order)
        for k, score in regression["metrics"].items():
            append_public(kind, "regression", k, score, order)
        for name, group in local[kind].items():
            for cohort, m in group.items():
                prefix = {"target": kind, "stage": "local_retrospective", "model": name, "scenario": cohort}
                for label, row in m["closed"]["per_class"].items():
                    classes.append(prefix | {"class": label, "accepted_recall": row["recall"]} | row)
                for actual, inner in m["confusion_open"].items():
                    for predicted, n in inner.items():
                        matrices.append(prefix | {"true": actual, "predicted": predicted, "rows": n})
                for row in m["IN_reliability"]:
                    reliability.append(prefix | row)
        for name, info in files["development"]["importance"].items():
            importance.extend({"target": kind, "model": name, "measure": info["measure"], "feature": k, "value": v}
                              for k, v in info["by_feature"].items())

    write_csv(out / "feature_ablation.csv", ablation)
    write_csv(out / "model_comparison.csv", comparison)
    write_csv(out / "per_class_metrics.csv", classes)
    write_csv(out / "confusion_matrices.csv", matrices)
    write_csv(out / "reliability.csv", reliability)
    write_csv(out / "feature_importance.csv", importance)
    return data, local


def availability(out):
    rows = []
    cache = Cache(CACHE)
    for filename in sorted((out / "features").glob("*.json")):
        receipt = read_json(filename)
        scenario = receipt["scenario"]
        canonical = cache.rows(scenario)
        source_names = cache.vocab["source"][canonical["source"]]
        for source, obj in sorted(receipt["sources"].items()):
            keep = source_names == source
            for name in sem.IDENTIFIERS:
                available = ~np.isin(cache.vocab[name][canonical[name][keep]], ("<missing>", "<not_applicable>"))
                obj["features"][name] = int(available.sum())
            for name, count in obj["features"].items():
                rows.append({"domain": "ait_ads_canonical", "group": scenario, "source": source, "feature": name,
                             "rows": obj["rows"], "observed": count,
                             "missing": obj["rows"] - count, "availability": count/obj["rows"]})
        for key, count in cache.info["scenarios"][scenario]["counts"].items():
            if key.startswith("input:") and key[6:] not in receipt["sources"]:
                rows.append({"domain": "ait_ads_raw_excluded", "group": scenario, "source": key[6:],
                             "feature": "__unsupported_source__", "rows": count, "observed": 0,
                             "missing": count, "availability": 0})
    for receipt in read_json(out / "local_feature_availability.json")["sources"]:
        for name, count in receipt["features"].items():
            rows.append({"domain": "local_manager", "group": receipt["cohort"], "source": receipt["source"], "feature": name,
                         "rows": receipt["rows"], "observed": count,
                         "missing": receipt["rows"] - count, "availability": count/receipt["rows"]})
    write_csv(out / "feature_availability.csv", rows)


def figures(out, data, local):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    dest = out / "figures"
    dest.mkdir(exist_ok=True)
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                         "axes.spines.right": False, "svg.fonttype": "none"})
    shades = ["#4B6584", "#147D67", "#AE5326"]
    colors = {"frozen": shades[0], "semantic": shades[1], "adjusted": shades[2]}

    def save(fig, name):
        fig.savefig(dest / f"{name}.svg", bbox_inches="tight", metadata={"Date": None})
        plt.close(fig)

    def grouped(ax, labels, values, names, *, horizontal=False):
        xp = np.arange(len(labels))
        width = .76 / len(names)
        for i, (name, series) in enumerate(zip(names, values, strict=True)):
            centers = xp + (i - (len(names)-1)/2) * width
            kwargs = {"height": width * .95} if horizontal else {"width": width * .95}
            bar = ax.barh if horizontal else ax.bar
            bar(centers, series, color=shades[i], label=name, **kwargs)
        if horizontal:
            ax.set_yticks(xp, labels)
            ax.set_xlim(0, 1)
        else:
            ax.set_xticks(xp, labels)
            ax.set_ylim(0, 1)
        ax.legend(loc="best", frameon=False, fontsize=8)

    fig, ax = plt.subplots(figsize=(8, 3.7), layout="constrained")
    metric_titles = ("Pooled Macro-F1", "Mean scenario Macro-F1")
    groups = [f"{kind.title()}\n{title}" for kind in data for title in metric_titles]
    values = [[], []]
    for kind, files in data.items():
        lock = files["selection_lock"]
        scores = files["regression"]["metrics"]
        for series, name in zip(values, ("frozen", lock["best_semantic"]), strict=True):
            m = scores[name]
            series.extend((m["pooled"]["macro_f1"], m["mean_scenario_macro_f1"]))
    grouped(ax, groups, values, ("Frozen V1", "Semantic candidate"))
    ax.set_title("AIT-ADS regression Macro-F1")
    ax.set_ylabel("Macro-F1")
    save(fig, "macro_f1_before_after")

    fig, axes = plt.subplots(1, 2, figsize=(12.5, 4.8), layout="constrained")
    for ax, (kind, files) in zip(axes, data.items(), strict=True):
        cand = files["selection_lock"]["best_semantic"]
        labels = files["regression"]["classes"]
        metrics = files["regression"]["metrics"]
        bars = [[metrics[name]["pooled"]["per_class"][cl]["recall"] for cl in labels] for name in ("frozen", cand)]
        grouped(ax, [cl.replace("_", " ") for cl in labels], bars, ("Frozen V1", cand), horizontal=True)
        ax.invert_yaxis()
        ax.set_xlabel("Top-1 recall")
        ax.set_title(kind.title())
    save(fig, "per_class_recall")

    fig, axes = plt.subplots(1, 2, figsize=(12.5, 5), layout="constrained")
    for ax, (kind, files) in zip(axes, data.items(), strict=True):
        cand = files["selection_lock"]["best_semantic"]
        content = files["development"]["importance"][cand]
        points = sorted(content["by_feature"].items(), key=lambda item: item[1])[-12:]
        ax.barh([k.removeprefix("sem_").replace("_", " ") for k, _ in points], [v for _, v in points], color=shades[1])
        ax.set_xlabel(content["measure"].replace("_", " "))
        ax.set_title(f"{kind.title()} · {cand}")
    save(fig, "feature_importance")

    fig, axes = plt.subplots(2, 2, figsize=(13, 10), layout="constrained")
    for row, (kind, files) in zip(axes, data.items(), strict=True):
        cand = files["selection_lock"]["best_semantic"]
        labels = files["regression"]["classes"]
        for ax, name in zip(row, ("frozen", cand), strict=True):
            m = np.asarray(files["regression"]["metrics"][name]["pooled"]["confusion_matrix"])
            normalized = m / m.sum(axis=1, keepdims=True)
            im = ax.imshow(normalized, vmin=0, vmax=1, cmap="Blues")
            for i, j in np.ndindex(m.shape):
                ax.text(j, i, f"{m[i,j]:,}", ha="center", va="center", fontsize=8,
                        color="white" if normalized[i,j] > .55 else "#182739")
            ax.set_xticks(range(len(labels)), [k.replace("_", " ") for k in labels], rotation=34, ha="right")
            ax.set_yticks(range(len(labels)), [k.replace("_", " ") for k in labels])
            ax.set_xlabel("Predicted")
            ax.set_ylabel("Observed")
            ax.set_title(f"{kind.title()} · {name}")
    fig.colorbar(im, ax=axes, label="Share within observed class", shrink=.72)
    save(fig, "confusion_matrix")

    fig, axes = plt.subplots(1, 2, figsize=(11, 4), layout="constrained")
    for ax, (kind, files) in zip(axes, data.items(), strict=True):
        cand = files["selection_lock"]["best_semantic"]
        series = []
        for k in ("frozen", cand, cand + "_calibrated_alternate"):
            x = local[kind][k]["combined"]
            series.append([x["accepted_coverage"], x["open_set"]["accuracy"],
                           x["rejection"]["benign"]["ratio"], x["rejection"]["verified_out_of_taxonomy"]["ratio"]])
        grouped(ax, ("Accepted\ncoverage", "Open-set\naccuracy", "Benign\nrejection", "OOT\nrejection"),
                series, ("Frozen V1", "Semantic fixed", "Semantic calibrated"))
        ax.set_title(kind.title())
    save(fig, "coverage_and_open_set_accuracy")

    fig, axes = plt.subplots(2, 2, figsize=(10.5, 8), layout="constrained")
    for row, (kind, files) in zip(axes, data.items(), strict=True):
        candidate = files["selection_lock"]["best_semantic"]
        for ax, loc in zip(row, (False, True), strict=True):
            ax.plot([0, 1], [0, 1], ls="--", color="#8e9ba7")
            for k, label, color in zip(("frozen", candidate, candidate + "_calibrated_fixed"),
                                       ("Frozen V1", "Semantic", "Semantic calibrated"), colors.values(), strict=True):
                if loc:
                    m = local[kind][k]["combined"]
                    content, ece = m["IN_reliability"], m["IN_ECE"]
                else:
                    m = files["regression"]["metrics"][k]["pooled"]
                    content, ece = m["reliability"], m["ece_top_label_10_bins"]
                dots = [b for b in content if b["count"]]
                ax.plot([b["confidence"] for b in dots], [b["accuracy"] for b in dots], marker="o", ms=3, lw=1.2,
                        label=f"{label} ({ece:.3f})", color=color)
            ax.set(xlim=(0, 1), ylim=(0, 1), xlabel="Mean top-1 confidence", ylabel="Empirical top-1 accuracy")
            ax.set_title(f"{kind.title()} · {'local IN' if loc else 'AIT-ADS regression'}")
            ax.legend(title="Model (ECE)", loc="upper left", frameon=False, fontsize=7.5)
    save(fig, "reliability_diagrams")


def main(out):
    configure_vendor(out)
    initial = read_json(out / "protected_before.json")
    if initial != protected_hashes():
        raise ValueError("Protected V1 or V2 inputs changed")
    write_json(out / "protected_after.json", {"all_equal": True, "files": initial})
    availability(out)
    figures(out, *table_rows(out))


if __name__ == "__main__":
    main(Path(sys.argv[1]))

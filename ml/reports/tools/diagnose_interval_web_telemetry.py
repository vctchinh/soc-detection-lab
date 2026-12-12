"""Compare sealed fixture telemetry with the frozen Interval public population."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import re
from pathlib import Path

import numpy as np

from diagnose_interval_v1 import ART, CACHE, OUT, PUBLIC, columns, read, require, table, write
from interval_web_fixture import ROOT, lc
from siem_ml.alerts import adapt
from siem_ml.artifacts import load
from siem_ml.common import digest_file
from siem_ml.datasets import Cache
from siem_ml.evaluation import aligned_scores
from siem_ml.features import extract
from siem_ml.splitting import Taxonomy

EPISODE = "v1-web-20261209T123747-41bda411"
WEB = "web_recon"
NETWORK = "network_service_recon"
ACCESS = re.compile(r'^\S+ \S+ \S+ \[[^\]]+\] "([A-Z]+) [^"]+ HTTP/[^"]+" (\d{3}) (?:\d+|-)(.*)$')


def log_shape(raw):
    if not isinstance(raw, str) or not raw.strip():
        return "absent"
    if match := ACCESS.match(raw):
        method, status, suffix = match.groups()
        form = "combined" if suffix.strip().startswith('"') else "common"
        return f"apache-{form} {method} {status}"
    if raw.lstrip().startswith("{"):
        return "JSON"
    return "other text"


def describe(raw, counters):
    rule = raw.get("rule", {})
    groups = rule.get("groups", [])
    data = raw.get("data", {})
    signature = data.get("alert", {})
    counters["rule_id"][str(rule.get("id", "<absent>"))] += 1
    counters["decoder"][raw.get("decoder", {}).get("name", "<absent>")] += 1
    counters["group_set"][", ".join(sorted(groups)) or "<absent>"] += 1
    counters["individual_group"].update(set(groups))
    counters["full_log_shape"][log_shape(raw.get("full_log"))] += 1
    if "signature_id" in signature:
        counters["signature"][str(signature["signature_id"]) + " " + signature.get("signature", "")] += 1


def public(cache, taxonomy, split, contract, fixture_vectors):
    population = defaultdict(Counter)
    features = defaultdict(Counter)
    raw_counts = defaultdict(lambda: defaultdict(Counter))
    hashes = {}
    exact_matches = Counter()
    codes = {k: {v: i for i, v in enumerate(cache.vocab[k])}
             for k in contract.columns if k in cache.vocab}
    targets = {vector: {k: codes[k].get(v, -1) if k in codes else v
                        for k, v in zip(contract.columns, vector, strict=True)}
               for vector in fixture_vectors}
    for role, scenarios in split["partitions"].items():
        for scenario in scenarios:
            rows = cache.rows(scenario)
            web = rows[taxonomy.labels(rows) == taxonomy.classes.index(WEB)]
            sources = cache.vocab["source"][web["source"]]
            for source in set(sources):
                subset = web[sources == source]
                population[role][source] += len(subset)
                population[scenario][source] += len(subset)
                population["all"][source] += len(subset)
                for field in contract.columns:
                    values, counts = np.unique(subset[field], return_counts=True)
                    if field in cache.vocab:
                        values = cache.vocab[field][values]
                    else:
                        values = values.astype(int)
                    features[source, field].update({str(v): int(n) for v, n in zip(values, counts, strict=True)})
                for vector, target in targets.items():
                    if target["source"] != codes["source"][source]:
                        continue
                    matches = np.ones(len(subset), dtype=bool)
                    for field, value in target.items():
                        matches &= subset[field] == value
                    exact_matches[vector] += int(np.count_nonzero(matches))
            member = f"ait_ads/{scenario}_wazuh.json"
            digest = hashlib.sha256()
            pending = iter(zip(web["ordinal"], sources, web["episode"], strict=True))
            target = next(pending, None)
            with (PUBLIC / member).open("rb") as stream:
                for i, line in enumerate(stream, 1):
                    digest.update(line)
                    if target is not None and i == target[0]:
                        _, source, episode = target
                        raw = json.loads(line)
                        describe(raw, raw_counts[source])
                        population[cache.info["episodes"][str(episode)]["attack"]][source] += 1
                        target = next(pending, None)
            require(target is None and digest.hexdigest() == cache.info["dataset"]["files"][member]["sha256"],
                    f"Raw source alignment or digest mismatch for {member}")
            hashes[member] = digest.hexdigest()
    return population, features, raw_counts, hashes, exact_matches


def local(select, contract):
    source = ROOT / "acquisitions" / EPISODE
    evidence = ROOT / "manifests" / f"{EPISODE}.evidence"
    receipt_path = evidence / "receipt.json"
    receipt = read(receipt_path)
    lc.validate_published(source)
    require(receipt["episode_id"] == EPISODE and
            receipt["manager_manifest_sha256"] == digest_file(source / "SHA256SUMS") and
            all(digest_file(evidence / k) == v for k, v in receipt["files_sha256"].items()),
            "Fixture receipt mismatch")
    prior = OUT / "web-fixture" / EPISODE
    truth_path = prior / "ground_truth_source_review.csv"
    require(digest_file(truth_path) == read(prior / "checksums.json")[truth_path.name], "Fixture review changed")
    with truth_path.open(newline="") as f:
        truth = list(csv.DictReader(f))
    with (source / "alerts.jsonl").open("rb") as f:
        raw = [lc.alert(line)[0] for line in f]
    required = [(i, row, record) for i, (row, record) in enumerate(zip(truth, raw, strict=True), 1)
                if row["ground_truth_label"] == WEB]
    require(len(required) == 5 and all(i == int(r["manager_line"]) and r["alert_id"] == a["id"]
                                      for i, r, a in required), "Unexpected fixture cohort")
    canonical = [adapt(a, domain="local", partition=EPISODE, ordinal=i) for i, _, a in required]
    vectors = [extract(a, None, contract.columns) for a in canonical]
    rows = [{"alert_id": r["alert_id"], "manager_line": i, "eve_alert_line": r["eve_lines"],
             "eve_http_line": r["eve_http_lines"]} | dict(zip(contract.columns, vec, strict=True))
            for (i, r, _), vec in zip(required, vectors, strict=True)]
    details = []
    for i, row, a in required:
        detail = {"alert_id": row["alert_id"], "rule": a["rule"]["description"],
                  "groups": a["rule"]["groups"], "decoder": a.get("decoder"),
                  "embedded_eve_alert": a["data"]["alert"], "embedded_eve_http": a["data"].get("http"),
                  "full_log_shape": log_shape(a.get("full_log"))}
        details.append(detail)
    attribution = {}
    for variant in ("rule_aware", "rule_only"):
        directory = ART / variant
        require(digest_file(directory / "SHA256.json") == select["bundle_manifest_sha256"][variant],
                "Unexpected bundle identity")
        model, prep, own, meta = load(directory, trusted=True)
        require(meta["confidence_threshold"] == .8, "Unexpected threshold")
        classes = meta["taxonomy"]
        recon, web = classes.index(NETWORK), classes.index(WEB)
        indexes = list(model.classes_)
        recon_index, web_index = indexes.index(recon), indexes.index(web)
        data = columns([extract(a, None, own.columns) for a in canonical], own)
        missing = prep.unknown(data)
        matrix = prep.transform(data)
        scores = aligned_scores(model, matrix, len(classes))
        delta = model.coef_[recon_index] - model.coef_[web_index]
        intercept = float(model.intercept_[recon_index] - model.intercept_[web_index])
        names = list(prep.numeric)
        names.extend(next(k for k in prep.categories if name.startswith(k + "_"))
                     for name in prep.encoder.get_feature_names_out(prep.categories))
        output = []
        for row, vector, score, index in zip(rows, matrix.toarray(), scores, range(len(rows)), strict=True):
            contributions = {name: 0.0 for name in own.columns}
            for name, value in zip(names, vector * delta, strict=True):
                contributions[name] += float(value)
            log_odds = float(np.log(score[recon]) - np.log(score[web]))
            require(np.isclose(log_odds, sum(contributions.values()) + intercept, atol=1e-6),
                    "Attribution does not reconstruct model margin")
            output.append({"alert_id": row["alert_id"], "top1": classes[int(np.argmax(score))],
                           "confidence": float(max(score)), "web_recon_probability": float(score[web]),
                           "unknown_categories": [k for k, mask in missing.items() if mask[index]],
                           "log_odds_network_over_web": log_odds,
                           "intercept": intercept, "feature_contributions": contributions})
        attribution[variant] = output
    observed = Counter((a.get("location", "<absent>"), a.get("rule", {}).get("id", "<absent>"),
                        a.get("decoder", {}).get("name", "<absent>")) for a in raw)
    return rows, details, attribution, vectors, [{"location": k[0], "rule_id": k[1], "decoder": k[2],
                                                   "count": n} for k, n in observed.items()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUT / "web-native-telemetry-20261209")
    output = parser.parse_args().output
    require(not output.exists(), f"Output already exists: {output}")
    selection = read(ART / "selection.json")
    require(selection["winner"] == "rule_aware", "Unexpected frozen winner")
    directory = ART / selection["winner"]
    split = read(directory / "split_manifest.json")
    require(digest_file(CACHE / "manifest.json") == split["cache_manifest_sha256"], "Incorrect cache")
    require(digest_file(directory / "SHA256.json") == selection["bundle_manifest_sha256"]["rule_aware"],
            "Unexpected winner identity")
    _, _, contract, meta = load(directory, trusted=True)
    cache = Cache(CACHE)
    require(cache.info["dataset"] == read(directory / "dataset_manifest.json"), "Incorrect dataset manifest")
    taxonomy = Taxonomy(cache, "interval", meta["label_policy"], class_order=meta["taxonomy"])
    rows, details, attribution, vectors, manager = local(selection, contract)
    population, frequencies, raw_counts, hashes, exact_matches = public(cache, taxonomy, split, contract, vectors)
    feature_rows = [{"source": source, "feature": field, "value": value, "count": count}
                    for (source, field), counts in sorted(frequencies.items())
                    for value, count in counts.most_common()]
    comparison = [{"alert_id": row["alert_id"], "feature": field, "local_value": value,
                   "ait_native_mode": frequencies["native", field].most_common(1)[0][0],
                   "ait_native_same_value": frequencies["native", field][str(value)],
                   "ait_eve_mode": frequencies["suricata_eve", field].most_common(1)[0][0],
                   "ait_eve_same_value": frequencies["suricata_eve", field][str(value)]}
                  for row, vector in zip(rows, vectors, strict=True)
                  for field, value in zip(contract.columns, vector, strict=True)]
    output.mkdir(parents=True)
    table(output / "fixture_14_features.csv", rows)
    table(output / "feature_comparison.csv", comparison)
    table(output / "ait_web_recon_features.csv", feature_rows)
    write(output / "telemetry.json", {"population": population, "raw_alert_counts": raw_counts,
                                    "verified_raw_source_hashes": hashes, "fixture": details,
                                    "fixture_manager_alert_inventory": manager,
                                    "fixture_exact_vector_public_matches": [exact_matches[v] for v in vectors],
                                    "pairwise_frozen_attribution": attribution})
    print(json.dumps(population, indent=2))


if __name__ == "__main__":
    main()

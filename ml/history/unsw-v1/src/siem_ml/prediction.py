"""Offline predictions from a validated, trusted bundle."""
import json

import numpy as np

from .common import CLASSES
from .evaluation import aligned_scores


def predict_records(records, estimator, prep, contract, metadata):
    rows, positions, output = [], [], []
    for raw in records:
        result = {"model_version": metadata["model_version"], "feature_schema_version": contract.version,
                  "predicted_class": None, "per_class_scores": None, "attack_score": None,
                  "score_status": "unsupported", "reason": None}
        try:
            if not isinstance(raw, dict):
                raise ValueError("expected_json_object")
            rows.append(contract.parse(raw))
            positions.append(len(output))
        except ValueError as exc:
            result["reason"] = str(exc)
        output.append(result)
    if rows:
        data = {k: np.asarray([r[k] for r in rows]) for k in contract.inputs}
        data = contract.transform(data)
        unknown = prep.unknown(data)
        probabilities = aligned_scores(estimator, prep.transform(data))
        for i, pos in enumerate(positions):
            scores = probabilities[i]
            unseen = [k for k, flags in unknown.items() if flags[i]]
            attack = float(1 - scores[0])
            output[pos].update(predicted_class=CLASSES[scores.argmax()],
                               per_class_scores=dict(zip(CLASSES, scores.tolist(), strict=True)),
                               attack_score=attack, binary_attack=attack >= metadata["attack_threshold"],
                               score_status="scored_with_unknown" if unseen else "scored",
                               reason="unseen_categories:" + ",".join(unseen) if unseen else None)
    return output


def predict_file(source, destination, loaded, batch_size):
    if not 1 <= batch_size <= 512:
        raise ValueError("Batch size must be 1..512")
    with source.open(encoding="utf-8") as reader, destination.open("x", encoding="utf-8") as writer:
        records = []
        for line in reader:
            try:
                records.append(json.loads(line))
            except ValueError:
                records.append(None)
            if len(records) == batch_size:
                for record in predict_records(records, *loaded):
                    writer.write(json.dumps(record, allow_nan=False) + "\n")
                records.clear()
        for record in predict_records(records, *loaded):
            writer.write(json.dumps(record, allow_nan=False) + "\n")

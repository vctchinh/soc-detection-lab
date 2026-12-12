"""Replay a trusted semantic bundle offline on one Wazuh Manager JSONL capture."""
import argparse
from itertools import islice
import json
from pathlib import Path

from threadpoolctl import threadpool_limits

from local_replay import LocalProjector, predict_semantic
from siem_ml import artifacts
from siem_ml.prediction import records
from study import configure_vendor, temperature_transform


def replay(bundle, source, output, alternate=False):
    if not source.is_file():
        raise FileNotFoundError(source)
    configure_vendor(bundle.parents[2])
    model = artifacts.load(bundle, trusted=True)
    meta = model[3]
    classes = meta["taxonomy"]
    threshold = meta["confidence_threshold"]
    temperature = None
    if alternate:
        confidence = meta["alternate_confidence"]
        if confidence is None:
            raise ValueError("The bundle has no locked development calibration")
        threshold = confidence["alternate_threshold"]
        temperature = confidence["refit_temperature"]
    projector = LocalProjector(source.name)
    stream = records(source)
    start = 1
    with output.open("x", encoding="utf-8") as f, threadpool_limits(limits=1):
        while batch := list(islice(stream, 128)):
            projected = projector.project(batch)
            scores = predict_semantic(model, projected)
            for ordinal in range(start, start+len(batch)):
                row = {"ordinal": ordinal, "model_version": meta["model_version"], "threshold": threshold,
                       "prediction": None, "confidence": None, "class_scores": None}
                if ordinal in scores:
                    p = scores[ordinal]
                    if temperature is not None:
                        p = temperature_transform(p[None, :], temperature)[0]
                    row["class_scores"] = dict(zip(classes, p.tolist(), strict=True))
                    row["confidence"] = float(p.max())
                    if row["confidence"] >= threshold:
                        row["prediction"] = classes[int(p.argmax())]
                f.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
            start += len(batch)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--trust-local-artifact", action="store_true", required=True)
    parser.add_argument("--development-calibration", action="store_true")
    args = parser.parse_args()
    replay(args.bundle, args.input, args.out, args.development_calibration)

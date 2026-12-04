"""Immutable trusted-local bundles and benchmark-only lifecycle pointers."""
from contextlib import contextmanager
import fcntl
import importlib.metadata
import os
from pathlib import Path
import platform
import tempfile

import joblib

from .common import CLASSES, digest_file, identifier, read_json, write_json
from .features import Contract

FILES = {"bundle.joblib", "train_keys.bin", "raw_keys.bin", "metadata.json", "feature_schema.json", "class_mapping.json",
         "split_manifest.json", "dataset_manifest.json", "metrics.json", "config.json", "dependencies.json"}


def dependencies():
    return {"python": platform.python_version(), **{
        name: importlib.metadata.version(name) for name in ("numpy", "scipy", "scikit-learn", "joblib", "threadpoolctl")}}


def publish(path, model, prep, keys, raw_keys, documents):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".staging-") as temp:
        stage = Path(temp) / "bundle"
        stage.mkdir()
        joblib.dump((model, prep), stage / "bundle.joblib", compress=3)
        with (stage / "train_keys.bin").open("xb") as stream:
            stream.writelines(sorted(set(keys)))
        with (stage / "raw_keys.bin").open("xb") as stream:
            stream.writelines(sorted(set(raw_keys)))
        for name, payload in documents.items():
            write_json(stage / name, payload)
        if {p.name for p in stage.iterdir()} != FILES:
            raise ValueError("Incomplete bundle")
        write_json(stage / "SHA256.json", {name: digest_file(stage / name) for name in sorted(FILES)})
        with _lock(path.parent / ".publish.lock"):
            if path.exists() or path.is_symlink():
                raise FileExistsError(path)
            stage.rename(path)


def verify(path):
    manifest = read_json(path / "SHA256.json")
    if set(manifest) != FILES or {p.name for p in path.iterdir()} != FILES | {"SHA256.json"}:
        raise ValueError("Incomplete or unexpected bundle file set")
    for name, digest in manifest.items():
        member = path / name
        if member.is_symlink() or not member.is_file() or digest_file(member) != digest:
            raise ValueError(f"Artifact checksum mismatch: {name}")
    contract = Contract.from_snapshot(read_json(path / "feature_schema.json"))
    metadata = read_json(path / "metadata.json")
    mapping = read_json(path / "class_mapping.json")
    if (metadata.get("contract_sha256") != contract.digest or mapping.get("taxonomy") != list(CLASSES)
            or sorted(mapping.get("estimator_classes", [])) != list(range(len(CLASSES)))
            or metadata.get("deployment_status") != "diagnostic_only"
            or not 0 < metadata.get("attack_threshold", 0) < 1):
        raise ValueError("Artifact contract, taxonomy, threshold or deployment status mismatch")
    return metadata, contract


def load(path, *, trusted=False):
    if not trusted:
        raise ValueError("Explicit trust required for local joblib deserialization")
    metadata, contract = verify(path)
    if read_json(path / "dependencies.json") != dependencies():
        raise ValueError("Runtime version mismatch. Recreate bundle dependencies.")
    estimator, prep = joblib.load(path / "bundle.joblib")
    if (prep.contract.digest != contract.digest or not getattr(prep, "fitted_", False)
            or estimator.classes_.tolist() != read_json(path / "class_mapping.json")["estimator_classes"]):
        raise ValueError("Serialized estimator/preprocessing contract mismatch")
    return estimator, prep, contract, metadata


def read_keys(path, *, raw_projection=False):
    raw = (path / ("raw_keys.bin" if raw_projection else "train_keys.bin")).read_bytes()
    if len(raw) % 16:
        raise ValueError("Invalid fingerprint file")
    return [raw[i:i+16] for i in range(0, len(raw), 16)]


@contextmanager
def _lock(path):
    with path.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def _atomic_json(path, data):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / path.name
        write_json(staged, data)
        os.replace(staged, path)


def _qualified(root, relative):
    parts = Path(relative).parts
    if len(parts) != 3:
        raise ValueError("Expected version/run/candidate under artifact root")
    artifact = root.joinpath(*(identifier(part) for part in parts))
    if not artifact.resolve().is_relative_to(root.resolve()) or any(
            root.joinpath(*parts[:n]).is_symlink() for n in range(1, 4)):
        raise ValueError("Artifact must be local to the trusted root")
    metadata, _ = verify(artifact)
    selected = read_json(artifact.parent / "selection.json")
    validation = read_json(artifact / "metrics.json")["validation"]["full"]
    if (artifact.name not in selected["winners"].values()
            or digest_file(artifact / "SHA256.json") != selected["bundle_manifest_sha256"].get(artifact.name)
            or not metadata["eligible_for_selection"] or validation["macro_f1"] <= 0
            or any(v["support"] == 0 for v in validation["per_class"].values())):
        raise ValueError("Bundle did not pass benchmark validation/selection")
    return artifact.relative_to(root).as_posix()


def update_pointer(root, candidate=None, *, approve=False, rollback=False):
    if not approve:
        raise ValueError("Explicit benchmark approval required")
    root.mkdir(parents=True, exist_ok=True)
    path = root / "benchmark-pointer.json"
    with _lock(root / ".pointer.lock"):
        current = read_json(path) if path.exists() else {"active": None, "previous": None}
        requested = current["previous"] if rollback else candidate
        if not requested:
            raise ValueError("No benchmark target")
        target = _qualified(root, requested)
        if target == current["active"]:
            raise ValueError("Already active")
        updated = {"scope": "benchmark_only", "active": target, "previous": current["active"]}
        _atomic_json(path, updated)
    return updated


def compare(left, right):
    output = []
    basis = None
    for artifact in (left, right):
        metadata, _ = verify(artifact)
        scope = (metadata["dataset_sha256"], metadata["split_sha256"])
        if basis is not None and scope != basis:
            raise ValueError("Validation datasets/splits differ; direct comparison rejected")
        basis = scope
        output.append({"bundle": artifact.name, "metadata": metadata,
                       "validation": read_json(artifact / "metrics.json")["validation"]["full"]})
    return {"scope": "same_validation_rows", "models": output,
            "per_class_f1_delta_right_minus_left": {
                k: output[1]["validation"]["per_class"][k]["f1"] - output[0]["validation"]["per_class"][k]["f1"]
                for k in CLASSES}}

"""Verified AIT stream; reuse frozen V1 verifier, records reader and adapter."""
from collections import Counter
from pathlib import Path

from siem_ml.alerts import adapt
from siem_ml.common import digest_file, read_json
from siem_ml.datasets import _records, verify, verify_file


def verify_inputs(root, registry="ml/configs/datasets.json", *, members=None):
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError("AIT dataset unavailable: " + str(root.resolve()))
    spec = read_json(Path(registry))["ait_ads_v1"]
    if members is not None:
        return {"files": {name: verify_file(root, name, spec["files"][name]) for name in members}}
    return verify(root, spec)


def load_ait(root, scenario, manifest, *, stats=None, scopes=("wazuh", "aminer")):
    """Yield (ok/reject, scenario, Alert/reason) in original file order.

    Hashes checked before replay and again while exhausting each file. Consumer must
    exhaust this generator. No annotation/phase enters canonical features.
    """
    stats = stats if stats is not None else Counter()
    root = Path(root)
    ordinal = 0
    for scope in scopes:
        member = f"ait_ads/{scenario}_{scope}.json"
        spec = manifest["files"][member]
        path = root / member
        if digest_file(path) != spec["sha256"]:
            raise ValueError("AIT changed before replay: " + member)
        import hashlib
        digest = hashlib.sha256()
        rows = 0
        for _, record, raw in _records(path):
            rows += 1
            ordinal += 1
            digest.update(raw)
            try:
                canonical = adapt(record, domain="ait", partition=scenario, ordinal=ordinal)
            except ValueError as exc:
                reason = str(exc)
                stats["reject"] += 1
                stats["reason:" + reason] += 1
                yield "reject", scenario, reason
            else:
                stats["ok"] += 1
                stats["source:" + canonical.source] += 1
                yield "ok", scenario, canonical
        if rows != spec["rows"] or digest.hexdigest() != spec["sha256"]:
            raise ValueError("AIT changed during replay or row count mismatch: " + member)

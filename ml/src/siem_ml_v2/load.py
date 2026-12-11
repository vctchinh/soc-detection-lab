"""Streaming local input; preserve arrival order and expose all reject counts."""
from collections import Counter
from dataclasses import dataclass, field
import json
from pathlib import Path

from siem_ml.alerts import adapt


@dataclass
class LoadStats:
    counts: Counter = field(default_factory=Counter)
    runs: dict = field(default_factory=dict)


def load_local(raw_root="datasets/raw", *, stats=None, max_line_bytes=4 * 1024**2):
    """Yield (status, run_id, Alert or reason). No dedup silently discards rows.

    Empty runs remain in stats.runs; caller must exhaust the generator for totals.
    Missing root is an error, never a successful empty audit.
    """
    stats = stats if stats is not None else LoadStats()
    root = Path(raw_root)
    if not root.is_dir():
        raise FileNotFoundError(root)
    ordinal = 0
    for run in sorted(root.iterdir()):
        if not run.is_dir():
            continue
        counts = stats.runs.setdefault(run.name, Counter())
        path = run / "alerts.json"
        if not path.is_file():
            counts["missing_file"] += 1
            stats.counts["missing_file"] += 1
            continue
        with path.open("rb") as stream:
            while line := stream.readline(max_line_bytes + 1):
                ordinal += 1
                reason = None
                if len(line) > max_line_bytes:
                    while not line.endswith(b"\n"):
                        line = stream.readline(max_line_bytes + 1)
                        if not line:
                            break
                    reason = "line_too_long"
                elif not line.strip():
                    counts["blank"] += 1
                    stats.counts["blank"] += 1
                    continue
                else:
                    try:
                        record = json.loads(line.decode("utf-8"))
                        alert = adapt(record, domain="local", partition=run.name, ordinal=ordinal)
                    except UnicodeDecodeError:
                        reason = "invalid_utf8"
                    except json.JSONDecodeError:
                        reason = "invalid_json"
                    except ValueError as exc:
                        reason = str(exc)
                status, value = ("reject", reason) if reason else ("ok", alert)
                counts[status] += 1
                stats.counts[status] += 1
                if reason:
                    counts["reason:" + reason] += 1
                    stats.counts["reason:" + reason] += 1
                yield status, run.name, value

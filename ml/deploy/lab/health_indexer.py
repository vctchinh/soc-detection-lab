"""Check that the Indexer worker is updating health with a clean outbox."""

import json
from pathlib import Path
import sys
import time


def main(path):
    try:
        if time.time() - path.stat().st_mtime > 100:
            return 1
        report = json.loads(path.read_text(encoding="utf-8"))
        outbox = report["outbox"]
        pending = outbox.get("pending", 0)
        return int(bool(outbox.get("dead_letter") or pending > 10000
                        or (pending and report.get("bulk_documents_with_errors"))))
    except (OSError, ValueError, KeyError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))

"""Read AI counts from the lab Indexer for soc_status.sh."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy_assets import request


def main():
    counts = {}
    for index in ("wazuh-ai-alerts-*", "wazuh-ai-incidents*"):
        data = request("templates", f"/{index}/_count?allow_no_indices=true", None,
                       "application/json", "GET")
        if data["_shards"]["failed"]:
            raise ValueError(f"{index} has failed shards")
        counts[index] = data["count"]
        print(f"{index} = {counts[index]}")
    return int(not all(counts.values()))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, KeyError, OSError) as exc:
        sys.exit(str(exc) if isinstance(exc, ValueError) else "Không đọc được số tài liệu AI.")

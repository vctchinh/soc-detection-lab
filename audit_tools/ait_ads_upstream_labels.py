"""Check alignment of the optional upstream AIT-ADS labels archive, read-only."""

import argparse
import hashlib
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
from zipfile import ZipFile

from ait_ads_audit import alert_source, full_clock, timestamp


def alert_identity(alert, dataset):
    if dataset == "aminer":
        component = alert["AnalysisComponent"]["AnalysisComponentName"]
        observer = alert["AMiner"]["ID"]
        clock = alert["LogData"]["DetectionTimestamp"][-1]
        return int(clock), component, observer
    description = alert["rule"]["description"]
    if not description.startswith("Suricata: "):
        description = "Wazuh: " + description
    clock = timestamp(alert.get("@timestamp"))
    return int(clock) if clock is not None else None, description, alert["agent"].get("ip")


def read_records(root, scenario):
    for dataset in ("wazuh", "aminer"):
        path = root / "ait_ads" / f"{scenario}_{dataset}.json"
        with path.open("rb") as stream:
            for raw in stream:
                if dataset == "wazuh" and b"The average number" in raw:
                    continue
                yield dataset, json.loads(raw)


def compare(root, scenario, stream):
    header = next(stream).rstrip("\r\n")
    if header != "time,name,ip,host,short,time_label,event_label":
        raise ValueError("Unexpected upstream CSV header")
    tally = Counter()
    labels = defaultdict(Counter)
    crossed = defaultdict(Counter)
    records = read_records(root, scenario)
    for line in stream:
        tally["archive_rows"] += 1
        raw_time, rest = line.rstrip("\r\n").split(",", 1)
        description, ip, _host, _short, time_label, event_label = rest.rsplit(",", 5)
        item = next(records, None)
        if item is None:
            tally["archive_only"] += 1
            continue
        dataset, alert = item
        source = alert_source(alert, dataset)
        clock, name, observer = alert_identity(alert, dataset)
        tally["name_agrees"] += name == description
        tally["observer_agrees"] += observer == ip
        tally["index_or_detection_seconds_agree"] += str(clock) == raw_time
        if dataset == "wazuh":
            data_time = alert.get("data", {}).get("timestamp")
            pre = alert.get("predecoder", {}).get("timestamp")
            if data_time is not None:
                source_clock = timestamp(data_time)
            elif pre is not None:
                source_clock = timestamp(pre, "fast" if "/" in pre else "syslog")
            else:
                log = alert.get("full_log")
                embedded = json.loads(log) if isinstance(log, str) and log.startswith("{") else {}
                source_clock = full_clock(log, embedded, scenario)
        else:
            source_clock = clock
        time_agrees = source_clock is not None and str(int(source_clock)) == raw_time
        tally["original_seconds_agree"] += time_agrees
        tally["three_fields_agree"] += time_agrees and name == description and observer == ip
        tally["annotated_and_three_fields_agree"] += (
            event_label != "-" and time_agrees and name == description and observer == ip
        )
        labels[source][event_label] += 1
        if event_label != "-":
            crossed[event_label][time_label] += 1
    tally["json_only"] = sum(1 for _ in records)
    return {"tally": tally, "event_labels": labels, "annotated_by_time_label": crossed}


def inspect_keys(stream):
    """Measure collisions of the three fields used for positional alignment."""
    next(stream)
    frequencies = Counter()
    annotations = {}
    label_conflicts = set()
    positive_conflicts = set()
    phase_conflicts = set()
    for line in stream:
        clock, rest = line.rstrip("\r\n").split(",", 1)
        name, observer, _host, _short, phase, label = rest.rsplit(",", 5)
        identity = f"{clock}\0{name}\0{observer}".encode()
        key = hashlib.blake2b(identity, digest_size=16).digest()
        frequencies[key] += 1
        previous_label, previous_phase = annotations.setdefault(key, (label, phase))
        if label != previous_label:
            label_conflicts.add(key)
        if phase != previous_phase:
            phase_conflicts.add(key)
        if label != "-" and previous_label == "-":
            annotations[key] = (label, previous_phase)
        elif label != "-" and label != previous_label:
            positive_conflicts.add(key)
    return {
        "unique": len(frequencies),
        "repeated_keys": sum(n > 1 for n in frequencies.values()),
        "rows_in_repeated_keys": sum(n for n in frequencies.values() if n > 1),
        "annotation_conflicts": len(label_conflicts),
        "annotated_class_conflicts": len(positive_conflicts),
        "time_phase_conflicts": len(phase_conflicts),
        "rows_in_annotation_conflict": sum(frequencies[key] for key in label_conflicts),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--ait", type=Path, default=Path("../datasets/public/AIT-ADS"))
    parser.add_argument("--archive-keys", action="store_true", help="profile repeated alignment tuples")
    args = parser.parse_args()
    result = {}
    with ZipFile(args.archive) as archive:
        for path in sorted(archive.namelist()):
            if not path.endswith("_alerts.txt"):
                continue
            scenario = Path(path).name.removesuffix("_alerts.txt")
            with archive.open(path) as entry, io.TextIOWrapper(entry, encoding="utf-8") as stream:
                result[scenario] = (
                    inspect_keys(stream) if args.archive_keys else compare(args.ait, scenario, stream)
                )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()

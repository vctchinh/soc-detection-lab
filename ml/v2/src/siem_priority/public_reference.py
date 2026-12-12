"""AIT-LDS raw reference with guarded line truth and streaming causal replay."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import gzip
from hashlib import blake2b, sha256
from itertools import groupby
import json
import re
import shutil
from zipfile import ZipFile

from siem_ml.alerts import timestamp

from .behavior import DNS, HTTP, BehavioralHistory, dns_record, dns_target, http_time, raw_event, token
from .collection import digest
from .reference import available_mib

FAMILIES = {"dns": DNS, "http_access": HTTP}
PARTITIONS = {"russellmitchell": "fit", "santos": "calibration", "fox": "evaluation"}
GUARD = 300
ROTATION = re.compile(r"(?:\.(\d+))?(?:\.gz)?$")
HTTP_TIME = re.compile(r"\[([^\]]+)\]")
CONTRACT = "ait-lds-raw-reference-1"


def load(path):
    return json.loads(path.read_text())


def resources(path):
    if available_mib() < 768 or shutil.disk_usage(path).free < 256 * 1024**2:
        raise RuntimeError("insufficient available RAM or disk for pilot")


def zip_lines(archive, member):
    with archive.open(member) as raw:
        if member.endswith(".gz"):
            with gzip.GzipFile(fileobj=raw) as stream:
                yield from stream
        else:
            yield from raw


def split_name(path):
    match = ROTATION.search(path)
    return path[:match.start()], int(match[1] or 0)


def selected_files(audit, route):
    files = [item for item in audit["files"] if FAMILIES.get(item["family"]) == route]
    files.sort(key=lambda item: (split_name(item["path"])[0], -split_name(item["path"])[1], item["path"]))
    for logical, members in groupby(files, key=lambda item: split_name(item["path"])[0]):
        yield logical, list(members)


def labels(archive, path):
    previous = 0
    for raw in zip_lines(archive, path):
        row = json.loads(raw)
        line = row["line"]
        if type(line) is not int or line <= previous or not row.get("labels"):
            raise ValueError(f"invalid original label ordinal in {path}")
        previous = line
        yield line, row


def joined(archive, item):
    # Enumerate physical rows, including content that cannot be parsed.
    source = item["path"]
    label_stream = labels(archive, item["label_path"]) if item["label_path"] else iter(())
    current = next(label_stream, None)
    for ordinal, raw in enumerate(zip_lines(archive, source), 1):
        evidence = None
        if current and ordinal == current[0]:
            evidence = current[1]
            current = next(label_stream, None)
        yield ordinal, raw, evidence
    if current:
        raise ValueError(f"label ordinal past EOF in {source}")


def file_copy_filter(archive, members):
    groups = defaultdict(list)
    for item in members:
        info = archive.getinfo(item["path"])
        groups[info.file_size, info.CRC].append(item)
    excluded = set()
    for items in groups.values():
        if len(items) == 1:
            continue
        verified = defaultdict(list)
        for item in items:
            hasher = sha256()
            for line in zip_lines(archive, item["path"]):
                hasher.update(line)
            verified[hasher.hexdigest()].append(item)
        for copies in verified.values():
            if sum(bool(item["label_path"]) for item in copies) > 1:
                raise ValueError("duplicate physical sources with multiple label companions")
            best = next((item for item in copies if item["label_path"]), copies[0])
            excluded.update(item["path"] for item in copies if item is not best)
    return excluded


def positive_evidence(archive, members, route, year):
    clocks, targets = set(), set()
    for item in members:
        if not item["label_path"]:
            continue
        for _, raw, truth in joined(archive, item):
            if not truth:
                continue
            text = raw.decode("utf-8", errors="replace")
            if route == DNS:
                at, body = dns_record(text, year)
                target = dns_target(body)
                if target:
                    targets.add(token(target))
            else:
                match = HTTP_TIME.search(text)
                at = http_time(match[1]) if match else None
            if at is None:
                raise ValueError(f"positive LDS line without valid clock: {item['path']}:{truth['line']}")
            clocks.add(at)
    return sorted(clocks), targets


def guarded_reference(at, target, broad, positive_clocks, positive_targets):
    if any(lo - GUARD <= at <= hi + GUARD for lo, hi in broad):
        return "guard_timeline_or_ads"
    if bisect_left(positive_clocks, at - GUARD) < bisect_right(positive_clocks, at + GUARD):
        return "guard_line_positive"
    if target is not None and target in positive_targets:
        return "positive_qname_overlap"
    return "proxy_normal"


def scan(archive_path, audit, route, stats, output_root):
    """Yield parsed rows and lineage. Both labeled and unlabeled input enter history."""
    start, end = map(timestamp, audit["simulation_utc"])
    broad = [tuple(map(timestamp, audit[name])) for name in (
        "attack_log_record_range_utc", "ads_phase_envelope_utc")]
    if not all(start <= lo <= hi <= end for lo, hi in broad):
        raise ValueError("invalid audit timeline or ADS phase envelope")
    year = int(audit["simulation_utc"][0][:4])
    with ZipFile(archive_path) as archive:
        for logical, items in selected_files(audit, route):
            resources(output_root)
            excluded = file_copy_filter(archive, items)
            stats["duplicate_members"] += len(excluded)
            items = [item for item in items if item["path"] not in excluded]
            # An independent labeling index is used for selection only.
            positive_clocks, positive_targets = positive_evidence(archive, items, route, year)
            history = BehavioralHistory()
            for item in items:
                member, companion = item["path"], item["label_path"]
                observer = member.split("/")[1]
                for number, raw, original_truth in joined(archive, item):
                    stats["physical_lines"] += 1
                    if original_truth:
                        stats["physical_attack_lines"] += 1
                    event = raw_event(route, raw.decode("utf-8", errors="replace"), observer, logical, year=year)
                    if event is None:
                        stats["out_of_contract_or_malformed"] += 1
                        stats["attack_out_of_contract_or_malformed"] += bool(original_truth)
                        continue
                    at = event.available_at
                    if not start <= at < end:
                        stats["outside_simulation"] += 1
                        continue
                    stats["in_scope"] += 1
                    coverage = "attack" if original_truth else "covered_unlabeled" if companion else "unknown"
                    mode = coverage
                    stats[coverage] += 1
                    values, quality = history.observe(event)
                    if coverage == "covered_unlabeled":
                        mode = guarded_reference(at, event.target, broad, positive_clocks, positive_targets)
                        stats[mode] += 1
                    stats[f"{mode}:{quality}"] += 1
                    yield (event, values, quality, mode, original_truth,
                           {"member": member, "line": number, "label_member": companion, "coverage": coverage},
                           raw)
            stats.update({f"history_{key}": count for key, count in history.stats.items()})


def priority_for_line(testbed, lineage, seed):
    source = f"{seed}:{testbed}:{lineage['member']}:{lineage['line']}"
    return int.from_bytes(blake2b(source.encode(), digest_size=16).digest(), "big")


def assets(archives, audit_dir, only_role=None):
    base = load(audit_dir / "complete" / "acquisition_manifest.json")
    manifest = {item["testbed"]: item for item in base["archives"]}
    for testbed, role in PARTITIONS.items():
        if only_role is not None and role != only_role:
            continue
        original = manifest[testbed]
        archive = archives / f"{testbed}_no-pcaps.zip"
        audit = audit_dir / "complete" / f"{testbed}_audit.json"
        if (not original["crc_pass"] or original["size_bytes"] != archive.stat().st_size
                or original["sha256"] != digest(archive)):
            raise ValueError(f"archive provenance mismatch for {testbed}")
        yield testbed, role, archive, load(audit), original["sha256"], digest(audit)

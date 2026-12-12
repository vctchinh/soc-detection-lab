"""Streaming audit of official AIT-LDS v2.1 ZIPs and local AIT-ADS exports."""
import argparse
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import csv
import gzip
import hashlib
from ipaddress import ip_address
import json
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import time
from zipfile import ZipFile

ZENODO = "https://zenodo.org/records/19483937"
PINS = {
    "fox": "27b09dd2876ec08ee99a9b53e8718c92",
    "russellmitchell": "abb43a46c70939ad9f98669e3510d2b7",
    "santos": "cb484a2c55ea03c63c556f0531fe8367",
}
UTC = timezone.utc
MONTH = {b"Jan": 1, b"Feb": 2, b"Mar": 3, b"Apr": 4, b"May": 5, b"Jun": 6,
         b"Jul": 7, b"Aug": 8, b"Sep": 9, b"Oct": 10, b"Nov": 11, b"Dec": 12}
ISO = re.compile(rb'^"?([0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-]\d\d:?\d\d)?)')
YEARLESS = re.compile(rb'^([A-Z][a-z]{2}) +(\d\d?) (\d\d):(\d\d):(\d\d) ')
AUDIT = re.compile(rb'msg=audit\((\d+(?:\.\d+)?):')
HTTP = re.compile(rb'\[(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-]\d{4})\]')
HTTPERR = re.compile(rb'^\[[A-Z][a-z]{2} ([A-Z][a-z]{2}) +(\d\d?) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (\d{4})\]')
FAST = re.compile(rb'^(\d\d)/(\d\d)/(\d{4})-(\d\d):(\d\d):(\d\d)(?:\.(\d+))?')
IP_LIKE = re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}\b')
ACCOUNT = re.compile(rb'(?:\bacct="([^"?]+)"|\bfor (?:invalid user )?([^ ]+) (?:from|by) |\buser[=< ]+([\w.@-]+))')
EVE_ALERT = re.compile(rb'"event_type"\s*:\s*"alert"')
EVE_HEAD = re.compile(rb'"timestamp"\s*:\s*"([^"]+)".{0,250}?"event_type"\s*:\s*"([^"]+)"')
AUTH_PROCESS = re.compile(rb'\b(sshd(?:-session|-auth)?|sudo|su|CRON|systemd-logind)\b')
DNS_QUERY = re.compile(rb'\bquery\[([^]]+)\]\s+\S+\s+from\s+(\S+)')
OPTIONAL_GZ = re.compile(r'\.\d+(?:\.gz)?$|\.gz$')
WINDOWS = (60, 300)


def iso(value):
    try:
        d = datetime.fromisoformat(value.decode() if isinstance(value, bytes) else value)
        return (d if d.tzinfo else d.replace(tzinfo=UTC)).timestamp()
    except (ValueError, TypeError, OverflowError):
        return None


def safe_members(z):
    seen = {}
    for info in z.infolist():
        name = info.orig_filename
        kind = stat.S_IFMT(info.external_attr >> 16)
        bits = name.rstrip("/").split("/")
        if (not name or name.startswith("/") or "\\" in name or "\0" in name
                or PureWindowsPath(name).drive or any(x in {"", ".", ".."} or ":" in x for x in bits)
                or kind not in {0, stat.S_IFREG, stat.S_IFDIR} or info.flag_bits & 1
                or name.rstrip("/") in seen):
            raise ValueError(f"unsafe or duplicate ZIP member {name!r}")
        seen[name.rstrip("/")] = info
    for name in seen:
        parts = name.split("/")
        for end in range(1, len(parts)):
            parent = seen.get("/".join(parts[:end]))
            if parent and not parent.is_dir():
                raise ValueError(f"member ancestor is a file: {name}")
    return {name: info for name, info in seen.items() if not info.is_dir()}


def raw_family(name):
    base = OPTIONAL_GZ.sub("", name.rsplit("/", 1)[-1]).lower()
    for k, v in (("auth", "auth"), ("audit", "audit"), ("dnsmasq", "dns"), ("openvpn", "vpn"),
                 ("eve.json", "eve"), ("fast.log", "suricata_fast"), ("syslog", "syslog")):
        if base == k or base == k + ".log":
            return v
    if base.endswith("access.log"):
        return "http_access"
    if base.endswith("error.log"):
        return "http_error"
    if base.endswith("system.cpu.log"):
        return "monitoring"
    return None


def raw_lines(z, name):
    with z.open(name) as raw:
        if name.endswith(".gz"):
            with gzip.GzipFile(fileobj=raw) as f:
                yield from f
        else:
            yield from raw


def label_entries(z, name):
    previous = 0
    for raw in raw_lines(z, name):
        row = json.loads(raw)
        number = row["line"]
        if type(number) is not int or number <= previous or not row.get("labels"):
            raise ValueError(f"non-increasing or invalid source label at {name}:{number}")
        previous = number
        yield number, row["labels"]


def clock(line, family, year):
    try:
        if family == "audit" and (m := AUDIT.search(line, 0, 130)):
            return float(m[1])
        if family == "http_access" and (m := HTTP.search(line, 0, 260)):
            offset = (int(m[7][1:3]) * 60 + int(m[7][3:])) * 60 * (1 if m[7][:1] == b"+" else -1)
            return datetime(int(m[3]), MONTH[m[2]], int(m[1]), int(m[4]), int(m[5]), int(m[6]), tzinfo=UTC).timestamp() - offset
        if family == "http_error" and (m := HTTPERR.match(line)):
            return datetime(int(m[6]), MONTH[m[1]], *map(int, m.groups()[1:5]), tzinfo=UTC).timestamp()
        if family in ("auth", "syslog", "dns") and (m := YEARLESS.match(line)):
            return datetime(year, MONTH[m[1]], *map(int, m.groups()[1:]), tzinfo=UTC).timestamp()
        if family == "suricata_fast" and (m := FAST.match(line)):
            sec = datetime(int(m[3]), int(m[1]), int(m[2]), *map(int, m.groups()[3:6]), tzinfo=UTC).timestamp()
            return sec + (float(b"0." + m[7]) if m[7] else 0)
        if m := ISO.match(line):
            return iso(m[1])
        if family == "monitoring" and line.startswith(b"{"):
            obj = json.loads(line)
            return iso(obj.get("@timestamp") or obj.get("timestamp"))
    except (ValueError, KeyError, TypeError, OverflowError):
        return None
    return None


def eve_keys(obj, at):
    alert = obj.get("alert") or {}
    if at is None or obj.get("event_type") != "alert" or not alert.get("signature_id"):
        return None, None
    flow = obj.get("flow_id")
    if type(flow) is int:
        flow = str(flow)
    elif isinstance(flow, str):
        try:
            numeric = Decimal(flow)
            flow = str(int(numeric)) if numeric.is_finite() and 0 <= numeric < 2**64 and numeric == int(numeric) else None
        except (InvalidOperation, ValueError, OverflowError):
            flow = None
    else:
        flow = None
    sig = str(alert["signature_id"])
    protocol = obj.get("proto")
    source_port, dest_port = (str(obj[k]) if obj.get(k) is not None else None for k in ("src_port", "dest_port"))
    net = (protocol.upper() if isinstance(protocol, str) else None, obj.get("src_ip"), source_port,
           obj.get("dest_ip"), dest_port)
    if None in (net[0], net[1], net[3]):
        return None, None
    return (round(at * 1000000), flow, sig, net) if flow is not None else None, (int(at), sig, net)


def key_text(line):
    return hashlib.blake2b(line.rstrip(b"\r\n"), digest_size=16).digest()


def observer_map(z):
    """Index explicit addresses from the static server inventory."""
    result = defaultdict(set)
    host = None
    address_list = False
    for line in z.read("processing/config/servers.yaml").decode().splitlines():
        if (entry := re.fullmatch(r"([\w-]+):", line)):
            host, address_list = entry[1], False
        elif line.startswith("  ") and not line.startswith("   "):
            field, _, value = line.strip().partition(":")
            address_list = field in {"ipv4_addresses", "ipv6_addresses"}
            if host is not None and field in {"default_ipv4_address", "default_ipv6_address"}:
                try:
                    result[str(ip_address(value.strip().strip("'\042")))].add(host)
                except ValueError:
                    continue
        elif host is not None and address_list and line.strip().startswith("- "):
            try:
                value = line.strip()[2:].strip("'\042").split("/", 1)[0]
                result[str(ip_address(value))].add(host)
            except ValueError:
                continue
    return result


class Alignment:
    """Index alert probes, retain counts and at most one lineage example per mode."""
    def __init__(self, path, start, end, spans, stride, *, only_eve=False, observers=None):
        self.lookups = [defaultdict(list) for _ in range(3)]
        self.probes = []
        self.source = Counter()
        self.stride = stride
        observers = observers or {}
        with path.open("rb") as f:
            for n, raw in enumerate(f, 1):
                if only_eve and not EVE_ALERT.search(raw, 0, min(len(raw), 20000)):
                    continue
                obj = json.loads(raw)
                data = obj.get("data") or {}
                family = raw_family(obj.get("location") or "")
                if data.get("event_type") == "alert":
                    family = "eve"
                if only_eve and family != "eve":
                    continue
                self.source[family or "other"] += 1
                if family not in ("eve", "auth", "syslog", "http_access", "http_error", "audit", "dns", "vpn"):
                    continue
                if family != "eve" and self.source[family] % stride != 1 % stride:
                    continue
                at = iso(obj.get("@timestamp"))
                if at is None or not start <= at < end:
                    continue
                if family == "eve":
                    exact, approx = eve_keys(data, iso(data.get("timestamp")))
                    native = None
                else:
                    full = obj.get("full_log")
                    native = (family, key_text(full.encode())) if full else None
                    exact = approx = None
                    if native is None:
                        continue
                probe_id = len(self.probes)
                phase = next((phase for s, e, phase in spans if s <= at < e), None)
                rule = obj.get("rule") or {}
                host_candidates = observers.get((obj.get("agent") or {}).get("ip"), ())
                self.probes.append({"n": n, "family": family, "at": at, "phase": phase, "rule_metadata": bool(rule.get("id")),
                                    "exact": 0, "approx": 0, "other_clock": 0, "examples": {},
                                    "host_candidates": host_candidates})
                for index, key in enumerate((exact, approx, native)):
                    if key is not None:
                        self.lookups[index][key].append(probe_id)

    def record(self, ids, mode, path, number, at, label):
        for i in ids:
            probe = self.probes[i]
            delta = at - probe["at"]
            status = mode
            if mode == "native":
                status = "exact" if int(at) == int(probe["at"]) else "approx" if abs(delta) <= 2 else "other_clock"
            probe[status] += 1
            probe["examples"].setdefault(status, {"file": path, "line": number, "lds_minus_ads_s": round(delta, 6),
                                                  "lds_rule_label_present": label})

    def event(self, family, path, number, at, raw, obj, label):
        if family == "eve":
            exact, approx = eve_keys(obj, at)
            if exact in self.lookups[0]:
                self.record(self.lookups[0][exact], "exact", path, number, at, label)
            if approx in self.lookups[1]:
                self.record(self.lookups[1][approx], "approx", path, number, at, label)
        elif self.lookups[2]:
            key = family, key_text(raw)
            if key in self.lookups[2]:
                self.record(self.lookups[2][key], "native", path, number, at, label)

    def report(self):
        families = defaultdict(Counter)
        phase_counts = defaultdict(Counter)
        deltas = defaultdict(list)
        examples = defaultdict(list)
        for p in self.probes:
            family = p["family"]
            mode = ("exact" if p["exact"] == 1 else "ambiguous_exact" if p["exact"] > 1 else
                    "approx" if p["approx"] == 1 else "ambiguous_approx" if p["approx"] > 1 else
                    "content_other_clock" if p["other_clock"] else "unmatched")
            families[family][mode] += 1
            families[family]["probes"] += 1
            families[family]["with_rule_id"] += p["rule_metadata"]
            phase_counts[family][("inside_" if p["phase"] else "outside_") + mode] += 1
            if mode in ("exact", "approx"):
                example = p["examples"][mode]
                deltas[family + ":" + mode].append(example["lds_minus_ads_s"])
                raw_host = example["file"].split("/")[1]
                host_status = ("ads_agent_not_in_inventory" if not p["host_candidates"] else
                               "ads_agent_host_match" if raw_host in p["host_candidates"] else "ads_agent_host_conflict")
                families[family][host_status] += 1
                if example["lds_rule_label_present"]:
                    families[family]["positive_lds_line_unique_join"] += 1
                if len(examples[family + ":" + mode]) < 3:
                    examples[family + ":" + mode].append({"ads_line": p["n"], **example})
        return {"source": dict(self.source), "native_stride_per_family": self.stride,
                "families": dict(families), "phase_match_counts": dict(phase_counts),
                "delta_s_min_median_max": {k: [min(v), sorted(v)[len(v) // 2], max(v)] for k, v in deltas.items()},
                "examples": dict(examples)}


def event_fields(family, raw):
    """Return structural keys only. Identifiers never enter the output inventory."""
    entity = None
    account = None
    obj = {}
    subtype = None
    port = proto = app = False
    if family == "eve":
        prefix = EVE_HEAD.search(raw, 0, 320)
        if prefix and prefix[2] == b"stats":
            obj = {"timestamp": prefix[1], "event_type": "stats"}
        else:
            try:
                obj = json.loads(raw)
            except ValueError:
                obj = {}
        subtype = obj.get("event_type")
        entity = obj.get("src_ip")
        port = type(obj.get("dest_port")) is int and obj["dest_port"] > 0
        proto = bool(obj.get("proto"))
        app = bool(obj.get("app_proto"))
    elif family in ("auth", "audit", "syslog", "dns", "vpn", "http_access", "http_error", "suricata_fast"):
        ip = IP_LIKE.search(raw, 0, min(650, len(raw)))
        entity = ip[0] if ip else None
        if family == "auth":
            match = AUTH_PROCESS.search(raw, 0, 190)
            subtype = match[1].decode() if match else "other_auth"
        if family in ("auth", "audit", "vpn"):
            match = ACCOUNT.search(raw, 0, min(700, len(raw)))
            account = next((g for g in match.groups() if g), None) if match else None
        if family == "dns" and (match := DNS_QUERY.search(raw)):
            subtype = "query"
            entity = match[2]
    return obj, subtype, entity, account, port, proto, app


def profile(z, name, family, label, start, end, span, alignment):
    counts = Counter()
    types = Counter()
    attack = Counter()
    first = last = previous = None
    gap = OrderedDict()
    recent = OrderedDict()
    year = datetime.fromtimestamp(start, UTC).year
    labels = label_entries(z, label) if label else iter(())
    pending = next(labels, None)
    for number, raw in enumerate(raw_lines(z, name), 1):
        counts["lines"] += 1
        tags = None
        if pending and pending[0] == number:
            tags = pending[1]
            counts["attack_keys_total"] += 1
            pending = next(labels, None)
        obj, subtype, peer, account, port, proto, app = event_fields(family, raw)
        at = iso(obj.get("timestamp")) if family == "eve" else clock(raw, family, year)
        if at is None or not start <= at < end:
            counts["unparsed_clock" if at is None else "outside_simulation"] += 1
            counts["attack_keys_ineligible"] += tags is not None
            continue
        counts["valid_clock"] += 1
        if tags:
            counts["attack_valid"] += 1
            attack.update(tags)
        elif label:
            counts["covered_unlabeled_valid"] += 1
            counts["covered_unlabeled_outside_attack_guard"] += at < span[0] - 300 or at >= span[1] + 300
        else:
            counts["coverage_unknown_valid"] += 1
        if subtype:
            types[str(subtype)] += 1
        counts["peer_present"] += peer is not None
        counts["account_hint_present"] += account is not None
        counts["transport_dstport_present"] += port
        counts["protocol_present"] += proto
        counts["app_protocol_present"] += app
        first = at if first is None else min(first, at)
        last = at if last is None else max(last, at)
        if previous is not None and at < previous:
            counts["physical_clock_regressions"] += 1
        previous = at
        # Bounded duplicate probe, within a single member, exact line bytes.
        h = hash(raw.rstrip(b"\r\n"))
        if h in recent:
            counts["repeat_exact_within_2048_distinct"] += 1
            recent.move_to_end(h)
        else:
            recent[h] = None
            if len(recent) > 2048:
                recent.popitem(last=False)
        if peer is not None:
            key = peer, account
            prior = gap.get(key)
            if prior is not None:
                delta = at - prior
                for sec in WINDOWS:
                    counts[f"same_entity_prior_{sec}s"] += 0 <= delta < sec
            if prior is None or at >= prior:
                gap[key] = at
                gap.move_to_end(key)
                if len(gap) > 4096:
                    gap.popitem(last=False)
                    counts["entity_probe_evictions"] += 1
        if family != "eve" or subtype == "alert":
            alignment.event(family, name, number, at, raw, obj, bool(tags))
    if pending:
        raise ValueError(f"source label ordinal exceeds raw member length: {label}:{pending[0]}")
    return {"path": name, "family": family, "label_path": label, "counts": dict(counts),
            "subtypes": dict(types), "attack_tags": dict(attack), "valid_clock_epoch_range": [first, last]}


def timestamps(z, name):
    values = {}
    for line in raw_lines(z, name):
        key, _, value = line.decode().partition(":")
        if key in ("start", "end"):
            values[key] = iso(value.strip().strip("'\042"))
    return values["start"], values["end"]


def checksums(path):
    sha, md5 = hashlib.sha256(), hashlib.md5()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            sha.update(block)
            md5.update(block)
    return sha.hexdigest(), md5.hexdigest()


def dump(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, ensure_ascii=False)
        f.write("\n")


def extract_metadata(z, members, dest):
    """Copy only static audit metadata, preserving safe paths and original bytes."""
    names = [name for name in members if name in {
        "dataset.yaml", "processing/config/servers.yaml", "gather/attacker_0/logs/attacks.log",
    } or (name.startswith("rules/") and name.endswith(".yaml"))]
    if dest.parent.is_symlink() or dest.exists() or dest.is_symlink() or sum(members[n].file_size for n in names) > 1048576:
        raise ValueError("metadata destination exists or metadata exceeds budget")
    dest.mkdir(mode=0o700, parents=True)
    for name in names:
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with z.open(members[name]) as source, target.open("xb") as output:
            shutil.copyfileobj(source, output, 65536)
    return [{"member": name, "path": str(dest / name), "bytes": members[name].file_size,
             "sha256": checksums(dest / name)[0]} for name in names]


def eve_only(args, phases):
    for testbed, pin in PINS.items():
        path = args.lds / "archives" / f"{testbed}_no-pcaps.zip"
        _, md5 = checksums(path)
        if md5 != pin:
            raise ValueError(f"archive failed provenance: {path}")
        with ZipFile(path) as z:
            members = safe_members(z)
            lo, hi = timestamps(z, "dataset.yaml")
            spans = [(float(r["start"]), float(r["end"]), r["attack"]) for r in phases if r["scenario"] == testbed]
            align = Alignment(args.ads / "ait_ads" / f"{testbed}_wazuh.json", lo, hi, spans, 1, only_eve=True, observers=observer_map(z))
            seen = 0
            for name in members:
                if not name.startswith("gather/") or raw_family(name) != "eve":
                    continue
                for ordinal, raw in enumerate(raw_lines(z, name), 1):
                    if not EVE_ALERT.search(raw, 0, 320):
                        continue
                    obj = json.loads(raw)
                    at = iso(obj.get("timestamp"))
                    if obj.get("event_type") == "alert" and at is not None and lo <= at < hi:
                        seen += 1
                        align.event("eve", name, ordinal, at, raw, obj, False)
            report = align.report() | {"valid_lds_eve_alerts": seen}
            dump(args.out / f"{testbed}_eve_alignment.json", report)
            print(testbed, report["families"], flush=True)


def main():
    argument = argparse.ArgumentParser(description=__doc__)
    argument.add_argument("--lds", type=Path, required=True)
    argument.add_argument("--ads", type=Path, required=True)
    argument.add_argument("--out", type=Path, required=True)
    argument.add_argument("--integrity", type=Path, help="precomputed CRC+MD5+SHA JSONL; hashes still rechecked")
    argument.add_argument("--extract-metadata", action="store_true")
    argument.add_argument("--align-eve-only", action="store_true")
    argument.add_argument("--stride", type=int, default=16)
    args = argument.parse_args()
    if args.stride < 1:
        argument.error("stride must be positive")
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    checks = {r["testbed"]: r for line in args.integrity.read_text().splitlines() if (r := json.loads(line))} if args.integrity else {}
    acquisitions = []
    with (args.ads / "labels.csv").open() as source:
        phases = list(csv.DictReader(source))
    if args.align_eve_only:
        eve_only(args, phases)
        return
    for testbed, pin in PINS.items():
        tick = time.monotonic()
        path = args.lds / "archives" / f"{testbed}_no-pcaps.zip"
        sha, md5 = checksums(path)
        if md5 != pin or (testbed in checks and (checks[testbed]["sha256"] != sha or checks[testbed]["crc_first_bad_member"])):
            raise ValueError(f"archive failed provenance/integrity: {path}")
        with ZipFile(path) as z:
            members = safe_members(z)
            if testbed not in checks and z.testzip() is not None:
                raise ValueError(f"archive failed CRC: {path}")
            extracted = extract_metadata(z, members, args.lds / "extracted" / testbed) if args.extract_metadata else []
            host_prefix = {n.split("/")[1] for n in members if n.startswith("gather/")}
            configured = re.findall(rb"^([\w-]+):\s*$", z.read("processing/config/servers.yaml"), re.M)
            start, end = timestamps(z, "dataset.yaml")
            timeline = [iso(line.split(maxsplit=2)[0] + b"T" + line.split(maxsplit=2)[1])
                        for line in raw_lines(z, "gather/attacker_0/logs/attacks.log") if line.strip()]
            span = min(x for x in timeline if x is not None), max(x for x in timeline if x is not None)
            ads_phases = [(float(r["start"]), float(r["end"]), r["attack"]) for r in phases if r["scenario"] == testbed]
            alignment = Alignment(args.ads / "ait_ads" / f"{testbed}_wazuh.json", start, end, ads_phases, args.stride, observers=observer_map(z))

            label_map = {"gather/" + name[7:]: name for name in members if name.startswith("labels/")}
            if set(label_map) - members.keys():
                raise ValueError(f"labels without raw member: {sorted(set(label_map) - members.keys())}")
            names = {}
            for name in members:
                if name.startswith("gather/") and len(name.split("/")) >= 4 and name.split("/")[2] == "logs":
                    family = raw_family(name)
                    if family and (family != "monitoring" or name in label_map):
                        names[name] = family
                    elif name in label_map:
                        names[name] = "covered_other"
            inventory = []
            for name, info in members.items():
                inventory.append({"path": name, "bytes": info.file_size, "compressed": info.compress_size,
                                  "crc32": f"{info.CRC:08x}", "stream_profiled": name in names})
            dump(args.out / f"{testbed}_members.json", inventory)
            files = []
            family_stats = defaultdict(Counter)
            print(testbed, "profile start", len(names), sum(members[n].file_size for n in names), flush=True)
            for name, family in names.items():
                stats = profile(z, name, family, label_map.get(name), start, end, span, alignment)
                files.append(stats)
                family_stats[family].update(stats["counts"])
                family_stats[family]["files"] += 1
                family_stats[family]["labeled_files"] += name in label_map
                family_stats[family]["member_bytes"] += members[name].file_size
                if family == "eve":
                    print(testbed, name, stats["counts"]["lines"], flush=True)
            elapsed = round(time.monotonic() - tick, 3)
            data = {"testbed": testbed, "gather_hosts": len(host_prefix), "configured_hosts": len(set(configured)),
                    "simulation_utc": [datetime.fromtimestamp(t, UTC).isoformat() for t in (start, end)],
                    "attack_log_record_range_utc": [datetime.fromtimestamp(t, UTC).isoformat() for t in span],
                    "attack_log_records": len(timeline), "ads_phase_intervals": len(ads_phases),
                    "ads_phase_envelope_utc": [datetime.fromtimestamp(t, UTC).isoformat() for t in
                                              (min(x[0] for x in ads_phases), max(x[1] for x in ads_phases))],
                    "family": dict(family_stats), "files": files, "alignment": alignment.report(),
                    "elapsed_seconds": elapsed}
            dump(args.out / f"{testbed}_audit.json", data)
            acquisitions.append({"testbed": testbed, "path": str(path.resolve()), "size_bytes": path.stat().st_size,
                                 "sha256": sha, "md5": md5, "official_md5": pin, "crc_pass": True,
                                 "regular_files": len(members), "expanded_bytes": sum(i.file_size for i in members.values()),
                                 "streamed_log_members": len(names), "streamed_label_members": len(label_map),
                                 "inventory": f"{testbed}_members.json", "metadata_extracted": extracted})
            print(testbed, "finished", elapsed, flush=True)
    dump(args.out / "acquisition_manifest.json", {"version": "AIT-LDS v2.1", "official_record": ZENODO,
         "license": "CC BY-NC-SA 4.0", "disk_free_bytes_at_end": shutil.disk_usage(args.out).free,
         "archives": acquisitions})


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Read-only SIEM inventory and statistics. JSON output contains aggregates only."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import resource
import sys
import time


SEED = 6179
CAP = 1024
MAX_LINE = 4 * 1024 * 1024
MAX_DIGESTS = 400_000
BLOCK = 4 * 1024 * 1024
EXPECTED_RULE = {
    'network_service_scanning': {'100101', '100102'},
    'brute_force_ssh': {'100103', '100110', '100111'},
    'http_get_beaconing': {'100001', '100003'},
    'c2_googleapis_beacon': {'100206', '100207'},
}
FLOW = ('pkts_toserver', 'pkts_toclient', 'bytes_toserver', 'bytes_toclient', 'age')
RULES = ('rule.level', 'rule.id', 'rule.firedtimes', 'rule.groups', 'rule.mitre.id')
PORTS = ('src_port', 'dest_port')


def parse_time(value):
    try:
        stamp = datetime.fromisoformat(value)
        return stamp if stamp.tzinfo is not None else None
    except (TypeError, ValueError):
        return None


def expand(obj, prefix=''):
    for key, value in obj.items():
        path = f'{prefix}.{key}' if prefix else key
        yield path, value
        if isinstance(value, dict):
            yield from expand(value, path)


class Field:
    def __init__(self, rng):
        self.count = Counter()
        self.distinct = set()
        self.minimum = self.maximum = None
        self.values = []
        self.seen = 0
        self.rng = rng

    def add(self, value):
        name = type(value).__name__
        self.count[name] += 1
        if value is None:
            return
        if isinstance(value, (str, list, dict)) and not value:
            self.count['empty'] += 1
        if isinstance(value, float) and not math.isfinite(value):
            self.count['nan' if math.isnan(value) else 'inf'] += 1
            return
        if self.distinct is not None:
            # In-memory equality only. Never emit original strings or identifiers.
            serialized = json.dumps(value, sort_keys=True, ensure_ascii=True)
            self.distinct.add(hashlib.blake2b(serialized.encode(), digest_size=12).digest())
            if len(self.distinct) > CAP:
                self.distinct = None
        if name not in ('str', 'list', 'int', 'float'):
            return
        x = len(value) if isinstance(value, (str, list)) else value
        self.minimum = x if self.minimum is None else min(x, self.minimum)
        self.maximum = x if self.maximum is None else max(x, self.maximum)
        self.seen += 1
        if len(self.values) < 256:
            self.values.append(x)
        else:
            index = self.rng.randrange(self.seen)
            if index < 256:
                self.values[index] = x

    def result(self):
        values = sorted(self.values)
        q = [values[int((len(values) - 1) * p)] for p in (.05, .5, .95)] if values else []
        return [self.count, len(self.distinct) if self.distinct is not None else '>1024',
                [self.minimum, *q, self.maximum] if values else []]


class Schema:
    def __init__(self):
        self.count = Counter()
        self.fields = defaultdict(dict)
        self.coverage = defaultdict(Counter)
        self.rng = random.Random(SEED)
        self.domain = Counter()
        self.profiled = Counter()

    def add(self, kind, record):
        self.count[kind] += 1
        # Counters in the large stats payload are operational metrics, excluded
        # from feature candidates. Profile a systematic 1/64 sample of them.
        if kind == 'stats' and (self.count[kind] - 1) % 64:
            return
        self.profiled[kind] += 1
        fields = self.fields[kind]
        for path, value in expand(record):
            if path not in fields:
                fields[path] = Field(self.rng)
            fields[path].add(value)
        data = record.get('data', {}) if kind.startswith('wazuh') else record
        if not isinstance(data, dict):
            return
        cov = self.coverage[kind]
        for field in ('proto', 'app_proto', 'src_ip', 'dest_ip', *PORTS):
            value = data.get(field)
            if value is not None and value != '':
                cov[field] += 1
        for parent, keys in [('flow', FLOW), ('http', ('length', 'status', 'http_method')),
                             ('tls', ('version',))]:
            obj = data.get(parent, {})
            if isinstance(obj, dict):
                for key in keys:
                    if obj.get(key) is not None and obj[key] != '':
                        cov[f'{parent}.{key}'] += 1
        flow = data.get('flow', {})
        if isinstance(flow, dict):
            valid = all(isinstance(flow.get(key), int) and flow[key] >= 0 for key in FLOW)
            if valid and isinstance(data.get('proto'), str) and data['proto']:
                cov['candidate_flow_6'] += 1
            counters = FLOW[:4]
            if all(isinstance(flow.get(key), int) and flow[key] >= 0 for key in counters):
                cov['candidate_counters_4'] += 1
            for key in FLOW:
                if key in flow and not (isinstance(flow[key], int) and flow[key] >= 0):
                    self.domain[f'{kind}:flow.{key}:nonnegative_int'] += 1
        for field in PORTS:
            if field in data:
                try:
                    assert 0 <= int(data[field]) <= 65535
                except (ValueError, TypeError, AssertionError):
                    self.domain[f'{kind}:{field}:port'] += 1
        if kind.startswith('wazuh'):
            flattened = dict(expand(record))
            for key in RULES:
                if flattened.get(key) is not None and flattened[key] != []:
                    cov[key] += 1
            level = flattened.get('rule.level')
            fired = flattened.get('rule.firedtimes')
            if (type(level) is int and 0 <= level <= 16 and type(fired) is int
                    and fired >= 0 and flattened.get('decoder.name')):
                cov['candidate_triage_3'] += 1

    def result(self):
        return {'counts': self.count, 'profiled': self.profiled, 'coverage': self.coverage, 'domain_errors': self.domain,
                'fields': {kind: {k: f.result() for k, f in values.items()}
                           for kind, values in self.fields.items()}}


def read_jsonl(path, offset=0):
    with path.open('rb') as stream:
        stream.seek(offset)
        while raw := stream.readline(MAX_LINE + 1):
            if len(raw) > MAX_LINE:
                raise ValueError(f'line exceeds limit: {path.name}')
            if not raw.strip():
                yield raw, None, 'blank'
                continue
            if not raw.strip(b'\x00\r\n\t '):
                yield raw, None, 'nul_padding'
                continue
            try:
                value = json.loads(raw)
                if not isinstance(value, dict):
                    yield raw, None, 'non_object'
                    continue
            except (UnicodeError, ValueError):
                yield raw, None, 'malformed'
                continue
            yield raw, value, None


def fingerprint(obj):
    encoded = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.blake2b(encoded.encode(), digest_size=16).digest()


def prefix_hash(path, checkpoints):
    """Check earlier prefix digests and compute SHA-256 in the same disk pass."""
    digest = hashlib.sha256()
    position = matched = 0
    with path.open('rb') as stream:
        for target in sorted(set(checkpoints) | {path.stat().st_size}):
            while position < target:
                block = stream.read(min(BLOCK, target - position))
                if not block:
                    raise EOFError(path.name)
                digest.update(block)
                position += len(block)
            if digest.hexdigest() == checkpoints.get(target):
                matched = target
    return digest.hexdigest(), matched


def kind_of(record, source):
    if source == 'eve':
        return record.get('event_type', 'UNKNOWN')
    data = record.get('data') or {}
    decoder = (record.get('decoder') or {}).get('name', '')
    if data.get('event_type') == 'alert' and 'alert' in data:
        return 'wazuh/suricata'
    if decoder.startswith('sshd') or (record.get('predecoder') or {}).get('program_name') == 'sshd':
        return 'wazuh/sshd'
    return 'wazuh/other'


def endpoints(record, source):
    if source == 'eve':
        return record.get('src_ip'), record.get('dest_ip')
    data = record.get('data') or {}
    return data.get('src_ip', data.get('srcip')), data.get('dest_ip')


def timestamp_info(record, info):
    stamp = parse_time(record.get('timestamp'))
    if stamp is None:
        info['invalid_timestamp'] += 1
        return None
    key = stamp.astimezone(timezone.utc).isoformat()
    info[f'offset_{stamp.strftime("%z")}'] += 1
    info['min'] = min(info.get('min', key), key)
    info['max'] = max(info.get('max', key), key)
    if key < info.get('last', key):
        info['inversions'] += 1
    info['last'] = key
    return stamp


def window(stamp, run):
    if stamp is None:
        return 'bad_time'
    start, end, collect = run
    if stamp < start:
        return 'before'
    if stamp < end:
        return 'episode'
    if collect is None:
        return 'post_end_unknown'
    return 'tail' if stamp < collect else 'after_collect'


def inspect_raw(base, max_rss):
    schema = defaultdict(Schema)
    raw = {}
    manifests = {}
    digest_runs = defaultdict(dict)
    embedded = Counter()
    for folder in sorted(base.iterdir()):
        paths = {path.name: path for path in folder.iterdir()}
        run_doc = json.loads(paths['run.json'].read_bytes())
        with paths['ground_truth.csv'].open(newline='', encoding='utf-8') as stream:
            gt = list(csv.DictReader(stream))
        times = tuple(parse_time(run_doc[key]) for key in ('start_utc', 'end_utc', 'collect_end_utc'))
        names = ('run_id', 'scenario', 'start_utc', 'end_utc')
        expected = dict(line.split(maxsplit=1)[::-1] for line in paths['SHA256SUMS'].read_text().splitlines())
        run_id = folder.name
        manifests[run_id] = {'scenario': run_doc['scenario'], 'gt': Counter((g['kind'], g['scenario'], g['success']) for g in gt),
                             'time': [run_doc[key] for key in ('start_utc', 'end_utc', 'collect_end_utc')],
                             'fields': list(run_doc), 'gt_fields': list(gt[0]) if gt else [],
                             'gt_disagree': sum(g[k] != run_doc[k] for g in gt for k in names),
                             'gt_host_matches_target': sum(g['host'] == run_doc['target'] for g in gt),
                             'run_id_matches_dir': run_doc['run_id'] == run_id}
        manifests[run_id]['gt'] = [[*k, v] for k, v in manifests[run_id]['gt'].items()]
        print(f'raw {run_id}', file=sys.stderr, flush=True)
        for name, path in sorted(paths.items()):
            info = Counter(bytes=path.stat().st_size)
            raw[f'{run_id}/{name}'] = info
            if name not in ('eve.json', 'alerts.json'):
                digest, _ = prefix_hash(path, {})
                info.update(records={'run.json': 1, 'ground_truth.csv': len(gt), 'SHA256SUMS': len(expected)}[name])
                info['sha256'] = digest
                if name in expected:
                    info['checksum_ok'] = digest == expected[name]
                continue
            source = name.split('.')[0]
            sha = hashlib.sha256()
            seen = digest_runs[source]
            kinds, windows, matched, rules = Counter(), Counter(), Counter(), Counter()
            near = set()
            run_examples = {}
            for line, record, error in read_jsonl(path):
                info['lines'] += 1
                sha.update(line)
                if error:
                    info[error] += 1
                    continue
                info['records'] += 1
                kind = kind_of(record, source)
                kinds[kind] += 1
                stamp = timestamp_info(record, info)
                phase = window(stamp, times)
                windows[phase] += 1
                matched[f'{kind}/{phase}'] += 1
                schema['raw'].add(kind, record)
                if phase in ('episode', 'tail'):
                    schema['raw_episode_tail'].add(kind, record)
                fp = fingerprint(record)
                members = seen.setdefault(fp, set())
                info['duplicate_within'] += run_id in members
                info['duplicate_cross_prior'] += bool(members - {run_id})
                members.add(run_id)
                if len(seen) > MAX_DIGESTS:
                    raise MemoryError('digest cap reached')
                src, dst = endpoints(record, source)
                if src == run_doc['attacker'] and dst == run_doc['target']:
                    matched[f'{kind}/{phase}/direct_pair'] += 1
                if source == 'alerts':
                    if (record.get('agent') or {}).get('id') == run_doc['agent_id']:
                        info['agent_match'] += 1
                    rule = record.get('rule') or {}
                    sid = str(rule.get('id', 'UNKNOWN'))
                    rules[sid] += 1
                    projected = {k: v for k, v in record.items() if k not in ('timestamp', 'id')}
                    key = fingerprint(projected)
                    info['near_wazuh_without_id_time'] += key in near
                    near.add(key)
                    if sid in EXPECTED_RULE[run_doc['scenario']]:
                        matched[f'expected_rule/{phase}'] += 1
                    if kind == 'wazuh/suricata':
                        full = record.get('full_log')
                        try:
                            eve = json.loads(full) if isinstance(full, str) else {}
                        except ValueError:
                            eve = {}
                        if isinstance(eve, dict) and eve.get('event_type') == 'alert':
                            embedded['parseable_eve_alert'] += 1
                            schema['embedded_eve'].add('alert', eve)
                            inner = parse_time(eve.get('timestamp'))
                            if stamp and inner:
                                delta = (stamp - inner).total_seconds()
                                key = 'negative' if delta < 0 else ('under_1s' if delta < 1 else ('under_60s' if delta < 60 else '60s_plus'))
                                embedded[key] += 1
                            data = record.get('data') or {}
                            for key in ('proto', *PORTS, 'flow_id'):
                                if key in data and key in eve:
                                    embedded[f'{key}_both'] += 1
                                    embedded[f'{key}_equal_string'] += str(data[key]) == str(eve[key])
                    if len(near) > MAX_DIGESTS:
                        raise MemoryError('projected digest cap reached')
                # Keep no raw samples in output. Capture a structural sketch for each subtype.
                if kind not in run_examples:
                    run_examples[kind] = list(record)
            info['sha256'] = sha.hexdigest()
            info['checksum_ok'] = info['sha256'] == expected.get(name)
            for key, value in [('kinds', kinds), ('windows', windows), ('matched', matched),
                               ('rules', rules), ('top_level_examples', run_examples)]:
                info[key] = value
            check_rss(max_rss)
    identities = defaultdict(set)
    for folder in sorted(base.iterdir()):
        doc = json.loads((folder / 'run.json').read_bytes())
        for name in ('agent_id', 'target', 'attacker', 'tool', 'c2_server', 'c2_endpoint'):
            if name in doc:
                identities[('all', name)].add(doc[name])
                identities[(doc['scenario'], name)].add(doc[name])
    grouping = {f'{label}/{field}': len(values) for (label, field), values in identities.items()}
    overlap = {source: Counter(len(groups) for groups in seen.values()) for source, seen in digest_runs.items()}
    return raw, manifests, schema, digest_runs, grouping, embedded, overlap


def check_rss(budget):
    if resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 > budget:
        raise MemoryError('audit RSS exceeded configured soft budget')


def inspect_snapshots(base, raw_base, raw_digests, schemas, max_rss):
    result = {}
    for source in ('eve', 'alerts'):
        filename = f'{source}.snapshot.jsonl'
        previous = {}
        # Retain exact statistics only for confirmed complete-file prefixes.
        candidates = sorted(base.glob(f'*/{filename}'), key=lambda p: (p.stat().st_size, p.name, p.parent.name))
        for path in candidates:
            nbytes = path.stat().st_size
            digest, offset = prefix_hash(path, {n: item['sha256'] for n, item in previous.items() if n <= nbytes})
            parent = previous.get(offset)
            info = Counter(parent['line_stats']) if parent else Counter()
            kinds = Counter(parent['kinds']) if parent else Counter()
            run_id = path.parent.name
            print(f'snapshot {source} {run_id} prefix={offset}', file=sys.stderr, flush=True)
            manifest = raw_base / run_id / 'run.json'
            run = json.loads(manifest.read_bytes()) if manifest.exists() else None
            times = tuple(parse_time(run[key]) for key in ('start_utc', 'end_utc', 'collect_end_utc')) if run else None
            # A different run's prefix can contain overlapping history. Cache the
            # match totals for each manifest as the archive grows without rereading.
            copied = parent['raw_match_all'] if parent else {}
            matches = Counter(copied)
            added = 0
            terminates = True
            for line, record, error in read_jsonl(path, offset):
                terminates = line.endswith(b'\n')
                added += 1
                info['lines'] += 1
                if error:
                    info[error] += 1
                    continue
                info['records'] += 1
                kind = kind_of(record, source)
                kinds[kind] += 1
                stamp = timestamp_info(record, info)
                schemas['snapshot_explicit'].add(kind, record)
                fp = fingerprint(record)
                for member in raw_digests[source].get(fp, ()):
                    matches[member] += 1
                if added % 50_000 == 0:
                    check_rss(max_rss)
            item = {'sha256': digest, 'bytes': nbytes, 'prefix_bytes': offset,
                    'prefix_from': parent['run'] if parent else None, 'run': run_id,
                    'new_lines_parsed': added, 'line_stats': info, 'kinds': kinds,
                    'raw_match_all': matches, 'match_same_raw_run': matches[run_id],
                    'collect_time_valid': bool(times and times[2])}
            if terminates:
                previous[nbytes] = item
            result[f'{run_id}/{filename}'] = item
            check_rss(max_rss)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('datasets', type=Path)
    parser.add_argument('--soft-budget-mib', type=int, default=600)
    args = parser.parse_args()
    start = time.monotonic()
    budget = args.soft_budget_mib * 1024**2
    raw_base = args.datasets / 'raw'
    raw, manifests, schemas, fingerprints, groups, embedded, overlap = inspect_raw(raw_base, budget)
    raw_elapsed = time.monotonic() - start
    snapshots = inspect_snapshots(args.datasets / 'snapshots', raw_base, fingerprints, schemas, budget)
    payload = {'raw': raw, 'manifests': manifests, 'snapshots': snapshots, 'groups': groups,
               'embedded': embedded, 'raw_overlap': overlap, 'seed': SEED,
               'schemas': {k: v.result() for k, v in schemas.items()},
               'raw_elapsed_s': raw_elapsed, 'elapsed_s': time.monotonic() - start,
               'peak_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    print(json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False))


if __name__ == '__main__':
    main()

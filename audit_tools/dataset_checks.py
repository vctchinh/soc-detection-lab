#!/usr/bin/env python3
"""Validate proposed split and emit redacted structural examples from raw logs."""

from collections import Counter, defaultdict
import csv
import itertools
import json
from pathlib import Path
import random
import resource
import sys
import time

from dataset_audit import EXPECTED_RULE, Field, SEED, Schema, fingerprint, kind_of, parse_time, read_jsonl, window


SPLIT = {
    'train': 'R101 R102 R201 R202 R203 R301 R302 R303 R401 R402 R403'.split(),
    'validation': 'R103 R204 R304 R404'.split(),
    'test': 'R104 R205 R305 R405'.split(),
}
SEGMENTS = {'episode', 'tail'}
LEAVES = {
    'alert': ('signature_id', 'severity', 'action'),
    'flow': ('pkts_toserver', 'pkts_toclient', 'bytes_toserver', 'bytes_toclient', 'age', 'state'),
    'http': ('http_method', 'status', 'length'),
    'tls': ('version',),
    'dns': ('type', 'rrtype', 'rcode'),
    'ssh': ('proto_version',),
}


def sanitize(value):
    if isinstance(value, int):
        return 0
    if isinstance(value, str):
        return '<redacted>'
    return None


def eve_example(record):
    result = {k: record[k] for k in ('event_type', 'proto', 'app_proto') if k in record}
    for key in ('timestamp', 'flow_id', 'src_port', 'dest_port'):
        if key in record:
            result[key] = record[key] if key == 'timestamp' else sanitize(record[key])
    for key, replacement in (('src_ip', '192.0.2.10'), ('dest_ip', '198.51.100.20')):
        if key in record:
            result[key] = replacement
    for parent, allowed in LEAVES.items():
        obj = record.get(parent)
        if isinstance(obj, dict):
            result[parent] = {k: obj[k] for k in allowed if k in obj}
    return result


def example(record, source):
    if source == 'eve':
        return eve_example(record)
    rule = record.get('rule') or {}
    data = record.get('data') or {}
    result = {'timestamp': record.get('timestamp'),
              'rule': {k: rule[k] for k in ('id', 'level', 'firedtimes') if k in rule},
              'decoder': {'name': (record.get('decoder') or {}).get('name')}}
    if data:
        result['data'] = eve_example(data)
        for key in ('srcip', 'srcuser', 'dstuser', 'srcport'):
            if key in data:
                result['data'][key] = sanitize(data[key])
    return result


def matching_pair(record, source, doc):
    if source == 'alerts':
        data = record.get('data') or {}
        if data.get('srcip') == doc['attacker'] and kind_of(record, source) == 'wazuh/sshd':
            if (record.get('agent') or {}).get('id') == doc['agent_id']:
                return 'ssh_src_agent'
    else:
        data = record
    src, dst = data.get('src_ip'), data.get('dest_ip')
    if src == doc['attacker'] and dst == doc['target']:
        return 'attacker_target'
    if src == doc['target'] and dst == doc['attacker']:
        return 'target_attacker'
    if src == doc['target'] or dst == doc['target']:
        return 'target_other'
    return 'other_or_unavailable'


def collection_checks(root, examples):
    metadata = Schema()
    runs = {}
    for folder in sorted(root.iterdir()):
        with (folder / 'ground_truth.csv').open(newline='', encoding='utf-8') as stream:
            for row in csv.DictReader(stream):
                metadata.add('ground_truth.csv', row)
        manifest = json.loads((folder / 'run.json').read_bytes())
        metadata.add('run.json', manifest)
        key = folder.name.split('_')[0]
        runs[key] = (folder, tuple(parse_time(manifest[k]) for k in ('start_utc', 'end_utc', 'collect_end_utc')))
    recovered = defaultdict(Counter)
    overlap = defaultdict(Counter)
    for source in ('eve', 'alerts'):
        folder, _ = runs['R102']
        keys = set()
        for _, record, error in read_jsonl(folder / f'{source}.json'):
            if not error:
                keys.add(fingerprint(record))
                if len(keys) > 400_000:
                    raise MemoryError('recovery digest cap reached')
        snapshots = root.parent / 'snapshots'
        for run in ('R102', 'R105'):
            folder, times = runs[run]
            path = snapshots / folder.name / f'{source}.snapshot.jsonl'
            for _, record, error in read_jsonl(path):
                if error:
                    continue
                kind = kind_of(record, source)
                if kind == 'wazuh/other' and len(examples[kind]) < 2:
                    examples[kind].append((f'{run} snapshot lịch sử', 'unadjudicated', example(record, source)))
                phase = window(parse_time(record.get('timestamp')), times)
                if phase not in SEGMENTS:
                    continue
                counter = recovered[f'{run}/{source}']
                counter[f'{phase}/{kind}'] += 1
                if run == 'R102' and fingerprint(record) not in keys:
                    counter[f'{phase}/{kind}/absent_raw'] += 1
        left, right = 'R103', 'R104'
        start = max(runs[left][1][0], runs[right][1][0])
        end = min(runs[left][1][2], runs[right][1][2])
        for run in (left, right):
            for _, record, error in read_jsonl(runs[run][0] / f'{source}.json'):
                if not error:
                    stamp = parse_time(record.get('timestamp'))
                    if stamp is not None and start <= stamp < end:
                        overlap[run][kind_of(record, source)] += 1
    return metadata.result(), recovered, overlap


def array_checks(root, inventory):
    started = time.monotonic()
    rng = random.Random(SEED)
    output = {}
    for scope in ('raw', 'snapshot_explicit', 'embedded_eve'):
        schemas = inventory['schemas'][scope]
        paths = {kind: [(path, path.split('.')) for path, v in fields.items() if 'list' in v[0]]
                 for kind, fields in schemas['fields'].items()}
        if scope == 'snapshot_explicit':
            sources = [(root / 'snapshots' / key, item['prefix_bytes']) for key, item in inventory['snapshots'].items()
                       if item['new_lines_parsed']]
        elif scope == 'raw':
            sources = [(root / 'raw' / key, 0) for key in inventory['raw'] if key.endswith(('eve.json', 'alerts.json'))]
        else:
            sources = [(root / 'raw' / key, 0) for key in inventory['raw'] if key.endswith('alerts.json')]
        profiled = defaultdict(dict)
        n = Counter()

        def add_branch(kind, path, value, seen):
            if path not in profiled[kind]:
                profiled[kind][path] = [0, Field(rng)]
            profiled[kind][path][1].add(value)
            seen.add(path)
            if isinstance(value, dict):
                for key, child in value.items():
                    add_branch(kind, f'{path}.{key}', child, seen)
            elif isinstance(value, list):
                for child in value:
                    add_branch(kind, f'{path}[]', child, seen)

        for path, offset in sources:
            source = path.name.split('.')[0]
            for _, record, error in read_jsonl(path, offset):
                if error:
                    continue
                kind = kind_of(record, source)
                if scope == 'embedded_eve':
                    if kind != 'wazuh/suricata' or not isinstance(record.get('full_log'), str):
                        continue
                    try:
                        record = json.loads(record['full_log'])
                    except ValueError:
                        continue
                    if not isinstance(record, dict) or record.get('event_type') != 'alert':
                        continue
                    kind = 'alert'
                n[kind] += 1
                seen = set()
                for label, nodes in paths.get(kind, ()):
                    value = record
                    for node in nodes:
                        value = value.get(node) if isinstance(value, dict) else None
                    if isinstance(value, list):
                        for item in value:
                            add_branch(kind, f'{label}[]', item, seen)
                for visited in seen:
                    profiled[kind][visited][0] += 1
        output[scope] = {'counts': n, 'paths': {kind: {k: [rows, f.result()] for k, (rows, f) in fields.items()}
                                              for kind, fields in profiled.items()}}
    print(json.dumps({'schemas': output, 'elapsed_s': time.monotonic() - started,
                      'peak_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}, sort_keys=True))


def main():
    if len(sys.argv) == 4 and sys.argv[2] == '--arrays':
        array_checks(Path(sys.argv[1]), json.loads(Path(sys.argv[3]).read_bytes()))
        return
    started = time.monotonic()
    root = Path(sys.argv[1]) / 'raw'
    split_map = {run: split for split, runs in SPLIT.items() for run in runs}
    examples = defaultdict(list)
    counts = defaultdict(Counter)
    roles = defaultdict(Counter)
    by_split = defaultdict(Counter)
    profiles = defaultdict(Counter)
    debug = defaultdict(Counter)
    for path in sorted(root.iterdir()):
        run = path.name.split('_')[0]
        split = split_map.get(run, 'quarantine')
        doc = json.loads((path / 'run.json').read_bytes())
        scenario = doc['scenario']
        times = tuple(parse_time(doc[k]) for k in ('start_utc', 'end_utc', 'collect_end_utc'))
        eve_alerts = set()
        window_groups = set()
        for source in ('eve', 'alerts'):
            for _, record, error in read_jsonl(path / f'{source}.json'):
                if error:
                    continue
                kind = kind_of(record, source)
                phase = window(parse_time(record.get('timestamp')), times)
                rule = str((record.get('rule') or {}).get('id', 'UNKNOWN'))
                tagged = rule in EXPECTED_RULE[scenario]
                if len(examples[kind]) < 2 and phase in SEGMENTS and run not in {r[0] for r in examples[kind]}:
                    examples[kind].append((run, 'rule-selected' if tagged else 'unadjudicated', example(record, source)))
                if phase not in SEGMENTS or split == 'quarantine':
                    continue
                counts[run][f'{phase}/{kind}'] += 1
                by_split[split, scenario][kind] += 1
                role = matching_pair(record, source, doc)
                roles[scenario][f'{kind}/{phase}/{role}'] += 1
                fp = fingerprint(record)
                profiles[split, source, 'exact'][fp] += 1
                if source == 'alerts':
                    if tagged:
                        counts[run][f'{phase}/sid_match'] += 1
                        by_split[split, scenario]['sid_match'] += 1
                    projection = {k: v for k, v in record.items() if k not in ('timestamp', 'id')}
                    profiles[split, source, 'ignore_id_timestamp'][fingerprint(projection)] += 1
                    if kind == 'wazuh/suricata':
                        try:
                            inner = json.loads(record.get('full_log') or '{}')
                        except (TypeError, ValueError):
                            inner = {}
                        debug[run]['embedded_in_same_run_raw_eve'] += fingerprint(inner) in eve_alerts
                        debug[run]['embedded_attempted'] += 1
                elif kind == 'alert':
                    eve_alerts.add(fp)
                elif kind == 'flow':
                    flow = record.get('flow') or {}
                    start, end, emitted = [parse_time(t) for t in (flow.get('start'), flow.get('end'), record.get('timestamp'))]
                    if start and end and emitted:
                        debug[run]['flow_times_complete'] += 1
                        debug[run]['flow_start_before_episode'] += start < times[0]
                        debug[run]['flow_end_after_episode'] += end >= times[1]
                        debug[run]['flow_emit_after_end_1s'] += (emitted-end).total_seconds() >= 1
                        debug[run]['flow_emit_after_end_60s'] += (emitted-end).total_seconds() >= 60
                        debug[run]['flow_start_end_invalid_order'] += end < start
                        debug[run]['flow_emit_before_end'] += emitted < end
                        if record.get('src_ip'):
                            window_groups.add((str(record['src_ip']), int(emitted.timestamp()) // 30))
                    else:
                        debug[run]['flow_times_incomplete'] += 1
                    projection = {'proto': record.get('proto'), 'app_proto': record.get('app_proto'),
                                  'counters': [flow.get(k) for k in LEAVES['flow']]}
                    profiles[split, 'flow', 'behavior_equal'][fingerprint(projection)] += 1
        debug[run]['flow_source_30s_windows'] = len(window_groups)
        if sum(len(p) for p in profiles.values()) > 400_000:
            raise MemoryError('split digest cap reached')
    overlaps = {}
    for source, method in [('eve', 'exact'), ('alerts', 'exact'), ('alerts', 'ignore_id_timestamp'),
                           ('flow', 'behavior_equal')]:
        for left, right in itertools.combinations(SPLIT, 2):
            a, b = profiles[left, source, method], profiles[right, source, method]
            common = a.keys() & b.keys()
            overlaps[f'{source}/{method}/{left}/{right}'] = [len(common), sum(a[k] for k in common),
                                                            sum(b[k] for k in common), a.total(), b.total()]
    metadata, recovery, overlap_collections = collection_checks(root, examples)
    print(json.dumps({'split': SPLIT, 'examples': examples, 'counts': counts, 'roles': roles, 'overlap': overlaps,
                      'diagnostics': debug, 'split_counts': {'/'.join(k): v for k, v in by_split.items()},
                      'metadata': metadata, 'snapshot_recovery': recovery, 'overlap_collections': overlap_collections,
                      'peak_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      'elapsed_s': time.monotonic() - started}, sort_keys=True))


if __name__ == '__main__':
    main()

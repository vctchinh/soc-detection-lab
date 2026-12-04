#!/usr/bin/env python3
"""Read-only UNSW-NB15 and EVE/Wazuh audit. Writes aggregate JSON to stdout."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path
import random
import resource
import sys
import struct
import time

from dataset_audit import expand, kind_of, parse_time, prefix_hash, read_jsonl, window

SEED = 6179
LIMIT = 300_000
RESERVOIR = 4096
GATE = 600 * 1024
SMALL = 'UNSW_NB15_training-set.csv'
LARGE = 'UNSW_NB15_testing-set.csv'
FILES = {'declared_train': SMALL, 'declared_test': LARGE}
CATS = ('Normal', 'Analysis', 'Backdoor', 'DoS', 'Exploits', 'Fuzzers', 'Generic', 'Reconnaissance', 'Shellcode', 'Worms')
TEXT = {'proto', 'service', 'state', 'attack_cat'}
FLOAT = {'dur', 'rate', 'sload', 'dload', 'sinpkt', 'dinpkt', 'sjit', 'djit', 'tcprtt', 'synack', 'ackdat'}
CORE = ('proto', 'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes')
PKT = CORE[:4]
PROJECTIONS = {'raw_all': None, 'raw_without_id': None, 'typed42_X': None,
               'flow6_X': CORE, 'pkt4_X': PKT, 'proto_X': ('proto',)}
NUM_BINS = {'dur': (0, .000001, .00001, .0001, .001, .01, .1, 1, 10, 100, 1000),
            'pkts': (0, 1, 2, 3, 5, 10, 100, 1000), 'bytes': (0, 64, 128, 256, 512, 1024, 4096, 65536, 1048576)}
PATHS = ('proto', 'app_proto', 'src_ip', 'dest_ip', 'src_port', 'dest_port', 'flow.pkts_toserver', 'flow.pkts_toclient',
         'flow.bytes_toserver', 'flow.bytes_toclient', 'flow.age', 'flow.start', 'flow.end', 'flow.state', 'flow.reason',
         'tcp.tcp_flags', 'tcp.tcp_flags_ts', 'tcp.tcp_flags_tc', 'http.http_method', 'http.length', 'ftp.command',
         'ftp.completion_code', 'flow_id', 'ip_v', 'ttl', 'sttl', 'dttl', 'tcp.rtt', 'tcp.src_win', 'tcp.dest_win')


def memory_check():
    if resource.getrusage(resource.RUSAGE_SELF).ru_maxrss > GATE:
        raise MemoryError('soft RSS budget exceeded')


def input_rows(path):
    with path.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.reader(stream, strict=True)
        header = next(reader)
        yield header
        yield from reader


def convert(key, raw):
    value = raw.strip()
    if not value or value.lower() in ('null', 'none', 'na', 'n/a'):
        return None, 'missing'
    if key in TEXT:
        return value, None
    try:
        if key in FLOAT:
            number = float(value)
            if not math.isfinite(number):
                return None, 'nan' if math.isnan(number) else 'inf'
            return (0.0 if number == 0 else number), None
        return int(value), None
    except ValueError:
        return None, 'invalid'


class Stats:
    def __init__(self, rng):
        self.rng = rng
        self.values = []
        self.card = set()
        self.count = Counter()
        self.lo = self.hi = None
        self.n = 0
        self.text = Counter()

    def add(self, value, issue=None):
        if issue:
            self.count[issue] += 1
            return
        if self.card is not None:
            self.card.add(value)
            if len(self.card) > RESERVOIR:
                self.card = None
        if isinstance(value, str):
            self.text[value] += 1
            x = len(value)
        else:
            x = value
        self.count['zero'] += x == 0
        self.count['negative'] += x < 0
        self.lo = x if self.lo is None else min(self.lo, x)
        self.hi = x if self.hi is None else max(self.hi, x)
        self.n += 1
        if len(self.values) < RESERVOIR:
            self.values.append(x)
        else:
            pos = self.rng.randrange(self.n)
            if pos < RESERVOIR:
                self.values[pos] = x

    def quantiles(self):
        values = sorted(self.values)
        return [values[int((len(values) - 1) * p)] for p in (.01, .25, .50, .75, .95, .99)] if values else []

    def result(self):
        return {'n': self.n, 'flags': self.count, 'distinct': len(self.card) if self.card is not None else '>4096',
                'quantiles': self.quantiles(), 'min': self.lo, 'max': self.hi, 'categories': self.text,
                'reservoir': len(self.values)}


class Distribution:
    def __init__(self):
        self.n = 0
        self.protocol = Counter()
        self.fields = {key: Stats(random.Random(SEED)) for key in CORE[1:]}
        self.hist = defaultdict(Counter)
        self.zero_dst = 0

    def add(self, row):
        self.n += 1
        self.protocol[(row.get('proto') or '<missing>').lower()] += 1
        self.zero_dst += row.get('dpkts') == 0
        for name, stats in self.fields.items():
            value = row.get(name)
            if value is None or value < 0:
                stats.add(None, 'unavailable')
                continue
            stats.add(value)
            limits = NUM_BINS['dur' if name == 'dur' else 'pkts' if name.endswith('pkts') else 'bytes']
            self.hist[name][bisect_left(limits, value)] += 1

    def result(self):
        return {'n': self.n, 'protocol': self.protocol, 'fields': {k: v.result() for k, v in self.fields.items()},
                'hist': self.hist, 'zero_dst': self.zero_dst}


def formula(row, stats):
    def probe(name, got, expect, atol=1e-5, rtol=1e-4):
        if got is None or expect is None or not math.isfinite(expect):
            return
        stats[f'{name}:n'] += 1
        stats[f'{name}:match'] += math.isclose(got, expect, rel_tol=rtol, abs_tol=atol)

    dur, sp, dp, sb, db = (row[k] for k in CORE[1:])
    if all(value is not None for value in (dur, sp, dp, sb, db)):
        stats['dur_zero'] += dur == 0
        stats['dur_zero_nonzero_rate'] += dur == 0 and bool(row['rate'])
        stats['packets_zero'] += sp + dp == 0
        stats['zero_dst_packet_nonzero_bytes'] += dp == 0 and db != 0
        if dur > 0:
            probe('rate:(n-1)/dur', row['rate'], (sp + dp - 1) / dur)
            probe('rate:n/dur', row['rate'], (sp + dp) / dur)
            probe('sload:8*bytes/dur', row['sload'], 8 * sb / dur)
            probe('dload:8*bytes/dur', row['dload'], 8 * db / dur)
            if sp > 0:
                probe('sload:8*bytes*(n-1)/(n*dur)', row['sload'], 8 * sb * (sp - 1) / (sp * dur))
            if dp > 0:
                probe('dload:8*bytes*(n-1)/(n*dur)', row['dload'], 8 * db * (dp - 1) / (dp * dur))
        if sp > 0:
            probe('smean:round(bytes/pkts)', row['smean'], round(sb / sp), atol=0, rtol=0)
            probe('smean:deviation<=0.5', row['smean'], sb / sp, atol=.5, rtol=0)
        if dp > 0:
            probe('dmean:round(bytes/pkts)', row['dmean'], round(db / dp), atol=0, rtol=0)
            probe('dmean:deviation<=0.5', row['dmean'], db / dp, atol=.5, rtol=0)
    if all(row[k] is not None for k in ('tcprtt', 'synack', 'ackdat')):
        probe('tcprtt:synack+ackdat', row['tcprtt'], row['synack'] + row['ackdat'], atol=2e-6, rtol=0)
    for key, limit in (('sttl', 255), ('dttl', 255), ('swin', 65535), ('dwin', 65535), ('stcpb', 2**32-1),
                       ('dtcpb', 2**32-1), ('is_ftp_login', 1), ('is_sm_ips_ports', 1), ('label', 1)):
        if row[key] is not None:
            stats[f'{key}:domain_error'] += not 0 <= row[key] <= limit


def public_profile(directory):
    result, by_scope = {}, defaultdict(Distribution)
    reference_header = None
    for role, filename in FILES.items():
        path = directory / filename
        rows = input_rows(path)
        header = next(rows)
        if reference_header is not None and header != reference_header:
            raise ValueError('different public headers')
        reference_header = header
        rng = random.Random(SEED)
        fields = {key: Stats(rng) for key in header}
        counts, labels, classes, combos, forms = (Counter() for _ in range(5))
        segments = defaultdict(Counter)
        samples = {}
        old_id = None
        id_bits = bytearray(LIMIT + 1)
        for index, values in enumerate(rows, 1):
            if index > LIMIT:
                raise MemoryError('public row limit exceeded')
            if len(values) != len(header):
                counts['width_error'] += 1
                continue
            typed = {}
            for key, raw in zip(header, values, strict=True):
                value, issue = convert(key, raw)
                fields[key].add(value, issue)
                typed[key] = value
                counts['outer_space_cells'] += raw != raw.strip()
            ident, label, cat = (typed[k] for k in ('id', 'label', 'attack_cat'))
            if isinstance(ident, int) and 0 < ident <= LIMIT:
                counts['id_duplicate'] += bool(id_bits[ident])
                id_bits[ident] = 1
                if old_id is not None:
                    counts['id_nonincreasing'] += ident <= old_id
                    counts['id_nonconsecutive'] += ident != old_id + 1
                old_id = ident
            else:
                counts['id_out_of_range'] += 1
            labels[str(label)] += 1
            classes[str(cat)] += 1
            combos[f'{label}/{cat}'] += 1
            segments[index // 10000][str(label)] += 1
            if label in (0, 1) and str(label) not in samples:
                samples[str(label)] = {k: typed[k] for k in (*CORE, 'service', 'state', 'attack_cat', 'label')}
            by_scope[role].add(typed)
            by_scope[f'{role}_y{label}'].add(typed)
            formula(typed, forms)
            if index % 10000 == 0:
                memory_check()
        profiles = {key: field.result() for key, field in fields.items()}
        bounds, outside = {}, Counter()
        for key, item in profiles.items():
            if key not in TEXT and item['quantiles']:
                q1, q3 = item['quantiles'][1], item['quantiles'][3]
                if q3 > q1:
                    bounds[key] = [q1 - 1.5 * (q3-q1), q3 + 1.5 * (q3-q1)]
        rows = input_rows(path)
        next(rows)
        for values in rows:
            if len(values) == len(header):
                for key, raw in zip(header, values, strict=True):
                    if key not in bounds:
                        continue
                    value, issue = convert(key, raw)
                    if not issue:
                        low, high = bounds[key]
                        outside[key] += value < low or value > high
        result[role] = {'file': filename, 'bytes': path.stat().st_size, 'sha256': prefix_hash(path, {})[0],
                        'n': labels.total(), 'counts': counts, 'labels': labels, 'categories': classes,
                        'combos': combos, 'segments': segments, 'fields': profiles, 'formulas': forms,
                        'samples': samples, 'tukey_fences': bounds, 'tukey_outside': outside}
    return reference_header, result, by_scope


def make_digest(values, positions, names, typed, model=False):
    if typed:
        row = [convert(key, values[pos])[0] for key, pos in zip(names, positions, strict=True)]
        for index, key in enumerate(names):
            if key in ('proto', 'service', 'state') and isinstance(row[index], str):
                row[index] = row[index].lower()
                if model and row[index] not in ('tcp', 'udp', 'icmp'):
                    row[index] = 'other'
            elif model and isinstance(row[index], (int, float)) and row[index] >= 0:
                row[index] = struct.unpack('!f', struct.pack('!f', math.log1p(row[index])))[0]
        data = json.dumps(row, separators=(',', ':'), allow_nan=False).encode()
    else:
        data = '\x1f'.join(values[pos] for pos in positions).encode()
    return hashlib.blake2b(data, digest_size=16).digest()


def overlap_profile(directory, header, mode, projection, *, include_test_slices=False):
    names = projection or tuple(key for key in header if mode == 'raw_all' or
                                (key != 'id' and (mode == 'raw_without_id' or key not in ('attack_cat', 'label'))))
    typed = not mode.startswith('raw')
    model = mode.startswith('model_')
    positions = [header.index(name) for name in names]
    li, ci = [header.index(name) for name in ('label', 'attack_cat')]
    signature = {}
    cat_bits = {category: 1 << i for i, category in enumerate(CATS)}
    for split, filename in enumerate((LARGE, SMALL)):
        rows = input_rows(directory / filename)
        next(rows)
        for index, row in enumerate(rows, 1):
            if len(row) != len(header):
                continue
            key = make_digest(row, positions, names, typed, model)
            item = signature.get(key)
            if item is None:
                if len(signature) >= LIMIT:
                    raise MemoryError('signature limit exceeded')
                item = [0, 0, 0, 0, 0, 0]
                signature[key] = item
            item[split] += 1
            item[2 + split] |= {'0': 1, '1': 2}.get(row[li], 4)
            item[4 + split] |= cat_bits.get(row[ci], 1 << len(CATS))
            if index % 10000 == 0:
                memory_check()
    out, witness, witness_cat = Counter(), Counter(), defaultdict(Counter)
    train_decision = {}
    for key, (n1, n2, b1, b2, c1, c2) in signature.items():
        for role, n, bm, cm in [('train', n1, b1, c1), ('test', n2, b2, c2)]:
            if n:
                out[f'{role}_distinct'] += 1
                out[f'{role}_duplicate_excess'] += n - 1
                out[f'{role}_rows_in_duplicate_group'] += n if n > 1 else 0
                out[f'{role}_binary_conflict_groups'] += bm.bit_count() > 1
                out[f'{role}_binary_conflict_rows'] += n if bm.bit_count() > 1 else 0
                out[f'{role}_category_conflict_groups'] += cm.bit_count() > 1
                out[f'{role}_category_conflict_rows'] += n if cm.bit_count() > 1 else 0
        if (b1 | b2).bit_count() > 1:
            out['all_binary_conflict_groups'] += 1
        if (c1 | c2).bit_count() > 1:
            out['all_category_conflict_groups'] += 1
        if n1 and n2:
            out['shared_keys'] += 1
            out['train_rows_shared'] += n1
            out['test_rows_shared'] += n2
            out['shared_with_different_binary_possible'] += (b1 | b2).bit_count() > 1
            out['shared_with_different_category_possible'] += (c1 | c2).bit_count() > 1
            out['shared_binary_disjoint'] += not (b1 & b2)
            out['shared_category_disjoint'] += not (c1 & c2)
        if n1 and mode in ('typed42_X', 'flow6_X', 'pkt4_X', 'model_pkt4_X', 'model_flow6_X'):
            if n2:
                status = 'train_removed_test_X_overlap'
            elif b1.bit_count() != 1 or b1 > 2:
                status = 'train_quarantined_binary_conflict'
            else:
                value = hashlib.blake2b(key, key=str(SEED).encode(), digest_size=8).digest()
                status = 'validation' if int.from_bytes(value, 'big') % 100 < 15 else 'train'
            train_decision[key] = status
            witness[f'{status}_groups'] += 1
            witness[f'{status}_rows'] += n1
            if b1 in (1, 2):
                witness[f'{status}_class{b1-1}'] += n1
    if train_decision:
        rows = input_rows(directory / LARGE)
        next(rows)
        for row in rows:
            if len(row) != len(header):
                continue
            key = make_digest(row, positions, names, typed, model)
            witness_cat[train_decision[key]][row[ci]] += 1
    test_slices = defaultdict(Counter)
    if include_test_slices:
        rows = input_rows(directory / SMALL)
        next(rows)
        for row in rows:
            if len(row) == len(header):
                key = make_digest(row, positions, names, typed, model)
                test_slices['shared_X' if signature[key][0] else 'unseen_X'][row[ci]] += 1
    return {'columns': names, 'metrics': out, 'witness': witness, 'witness_cat': witness_cat, 'test_slices': test_slices}


def nonnegative(value):
    return type(value) is int and value >= 0


def local_projection(record):
    flow = record.get('flow') or {}
    times = [parse_time(flow.get(name)) for name in ('start', 'end')]
    duration = (times[1] - times[0]).total_seconds() if all(times) else None
    return {'proto': record.get('proto'), 'dur': duration, 'spkts': flow.get('pkts_toserver'),
            'dpkts': flow.get('pkts_toclient'), 'sbytes': flow.get('bytes_toserver'), 'dbytes': flow.get('bytes_toclient')}


def local_profile(base, by_scope):
    counts, coverage, outcomes, direction = (defaultdict(Counter) for _ in range(4))
    run_distributions = defaultdict(Distribution)
    samples = defaultdict(list)
    for folder in sorted(base.iterdir()):
        run = folder.name.split('_')[0]
        doc = json.loads((folder / 'run.json').read_bytes())
        bounds = tuple(parse_time(doc[name]) for name in ('start_utc', 'end_utc', 'collect_end_utc'))
        for source in ('eve', 'alerts'):
            for _, record, error in read_jsonl(folder / f'{source}.json'):
                if error:
                    counts[run][f'{source}/{error}'] += 1
                    continue
                kind = kind_of(record, source)
                counts[run][kind] += 1
                data = record if source == 'eve' else record.get('data') or {}
                values = dict(expand(data))
                cov = coverage[kind]
                cov['n'] += 1
                for path in PATHS:
                    value = values.get(path)
                    if value is not None and value != '':
                        cov[path] += 1
                        cov[f'{path}:{type(value).__name__}'] += 1
                if data.get('src_ip') is not None and data.get('dest_ip') is not None and all(
                        data.get(key) is not None for key in ('src_port', 'dest_port')):
                    cov['all_ip_and_port'] += 1
                if source == 'alerts':
                    for key in ('srcip', 'srcport', 'dstuser'):
                        cov[f'data.{key}'] += data.get(key) is not None
                    cov['rule.level'] += (record.get('rule') or {}).get('level') is not None
                row = local_projection(data)
                got_pkt = (isinstance(row['proto'], str) and row['proto'] and row['dur'] is not None and row['dur'] >= 0
                           and all(nonnegative(row[k]) for k in ('spkts', 'dpkts')))
                got_all = got_pkt and all(nonnegative(row[k]) for k in ('sbytes', 'dbytes'))
                cov['pkt4_typed'] += bool(got_pkt)
                cov['flow6_typed'] += bool(got_all)
                if kind != 'flow':
                    if len(samples[kind]) < 2 and kind in ('alert', 'wazuh/suricata', 'wazuh/sshd'):
                        samples[kind].append({k: row[k] for k in CORE} | {'subtype': kind, 'scope': 'data' if source != 'eve' else 'root'})
                    continue
                if len(samples[kind]) < 2 and (run == 'R102' or not samples[kind]):
                    samples[kind].append({k: row[k] for k in CORE} | {'run': run, 'age': (data.get('flow') or {}).get('age')})
                run_dist = run_distributions[run]
                stats = outcomes[run]
                if got_all:
                    run_dist.add(row)
                    by_scope['local_all'].add(row)
                    by_scope['local_R102' if run == 'R102' else 'local_without_R102'].add(row)
                    if row['proto'].lower() in ('tcp', 'udp', 'icmp'):
                        sub = row['proto'].lower()
                        by_scope[f'local_all_{sub}'].add(row)
                        by_scope[f'local_without_R102_{sub}' if run != 'R102' else f'local_R102_{sub}'].add(row)
                phase = window(parse_time(record.get('timestamp')), bounds)
                stats[phase] += 1
                if got_all and phase in ('episode', 'tail') and bounds[2] is not None:
                    by_scope['local_eligible'].add(row)
                    by_scope['local_eligible_R102' if run == 'R102' else 'local_eligible_without_R102'].add(row)
                if row['dur'] is not None:
                    age = (data.get('flow') or {}).get('age')
                    if type(age) is int:
                        stats['age_duration_diff_ge1'] += abs(age - row['dur']) >= 1
                        stats['age_zero_duration_nonzero'] += age == 0 and row['dur'] > 0
                src, dst = data.get('src_ip'), data.get('dest_ip')
                if (src, dst) == (doc['attacker'], doc['target']):
                    direction[run]['attacker_to_target'] += 1
                elif (src, dst) == (doc['target'], doc['attacker']):
                    direction[run]['target_to_attacker'] += 1
                else:
                    direction[run]['other_or_missing'] += 1
        memory_check()
    return {'counts': counts, 'coverage': coverage, 'outcomes': outcomes, 'direction': direction, 'samples': samples,
            'runs': {k: v.result() for k, v in run_distributions.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('datasets', type=Path)
    parser.add_argument('--extra-projections', action='store_true')
    args = parser.parse_args()
    start = time.monotonic()
    directory = args.datasets / 'public' / 'UNSW'
    if args.extra_projections:
        header = next(input_rows(directory / SMALL))
        result = {mode: overlap_profile(directory, header, mode, keys, include_test_slices=True) for mode, keys in
                  [('typed42_X', None), ('model_pkt4_X', PKT), ('model_flow6_X', CORE)]}
        print(json.dumps({'profiles': result, 'elapsed': time.monotonic() - start,
                          'peak_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}, sort_keys=True))
        return
    dictionary = directory / 'NUSW-NB15_features.csv'
    with dictionary.open(encoding='cp1252', newline='') as stream:
        metadata = list(csv.DictReader(stream))
    header, public, scopes = public_profile(directory)
    sys.stderr.write(f'Public profiles done in {time.monotonic()-start:.1f}s\n')
    local = local_profile(args.datasets / 'raw', scopes)
    sys.stderr.write(f'Local raw profiles done in {time.monotonic()-start:.1f}s\n')
    profiles = {}
    for mode, projection in PROJECTIONS.items():
        profiles[mode] = overlap_profile(directory, header, mode, projection)
        sys.stderr.write(f'{mode} done in {time.monotonic()-start:.1f}s\n')
    result = {'public': public, 'header': header, 'local': local, 'profiles': profiles,
              'metadata': {'n': len(metadata), 'columns': list(metadata[0]), 'bytes': dictionary.stat().st_size,
                           'sha256': prefix_hash(dictionary, {})[0], 'fields': [[row['Name'], row['Type ']] for row in metadata]},
              'scopes': {name: dist.result() for name, dist in scopes.items()}, 'bins': NUM_BINS, 'seed': SEED,
              'elapsed': time.monotonic() - start, 'peak_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    print(json.dumps(result, allow_nan=False, sort_keys=True))


if __name__ == '__main__':
    main()

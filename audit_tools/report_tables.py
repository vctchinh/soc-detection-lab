#!/usr/bin/env python3
"""Render aggregate evidence tables without displaying source record content."""

from collections import Counter, defaultdict
from datetime import datetime
import itertools
import json
from pathlib import Path
import sys


def tab(headers, rows):
    lines = ['| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join('---' for _ in headers) + ' |']
    for row in rows:
        lines.append('| ' + ' | '.join(str(x).replace('|', '\\|') for x in row) + ' |')
    return '\n'.join(lines)


def pct(count, n):
    return f'{100 * count / n:.2f}%' if n else '—'


def c(code):
    return f'`{code}`'


def compact(mapping):
    return ', '.join(f'{k}={v}' for k, v in sorted(mapping.items())) or '—'


def interval(item):
    return f'{item["min"]} → {item["max"]}' if 'min' in item else '—'


def duration_rows(files):
    return sum(item.get('records', 0) for item in files)


def total_field(files, key):
    return sum(x.get(key, 0) for x in files)


def inventory(a):
    lines = ['**VERIFIED.** Inventories bên dưới tính bytes logic từng tệp, không cộng overhead filesystem. '
             'SHA-256 rút gọn 12 ký tự để tra chéo; script ở mục 17 xuất hash đầy đủ. '
             'Tên thư mục đầy đủ là group key vật lý. `records` đếm JSON object hợp lệ, data row CSV, hoặc mục checksum. '\
             'Khoảng thời gian là timestamp nhỏ nhất/lớn nhất, chuẩn UTC.']
    for group, items in [('raw', a['raw']), ('snapshots', a['snapshots'])]:
        rows = []
        size = sum(x['bytes'] for x in items.values())
        lines.append(f'### {group} — {len(items)} tệp, {size:,} B')
        for key, item in items.items():
            folder, filename = key.split('/')
            source = ('Suricata EVE' if filename.startswith('eve.') else
                      'Wazuh manager' if filename.startswith('alerts.') else 'Metadata lab')
            fmt = ('JSONL' if source != 'Metadata lab' else
                   'CSV' if filename.endswith('.csv') else 'JSON' if filename.endswith('.json') else 'text SHA-256')
            stats = item.get('line_stats', item)
            when = interval(stats)
            if group == 'raw':
                status = ('checksum OK' if item.get('checksum_ok') else 'checksum lệch' if 'checksum_ok' in item else 'manifest')
                if item.get('top_level_examples'):
                    status += ', cột cấp đầu ở record đại diện: ' + compact(
                        {k: len(v) for k, v in item['top_level_examples'].items()})
                if filename in ('ground_truth.csv', 'run.json'):
                    manifest = a['manifests'][folder]
                    status += f', {len(manifest["fields" if filename == "run.json" else "gt_fields"])} cột'
                    start, end, collect = manifest['time']
                    when = f'{start} → {end}'
                    if filename == 'run.json':
                        when += f' (collect {collect})'
                if filename == 'run.json' and folder.startswith('R105'):
                    status += ', lỗi collect end'
            else:
                parent = item['prefix_from'] or '—'
                status = f'prefix {parent}, {item["prefix_bytes"]:,} B; khớp raw cùng run {item["match_same_raw_run"]:,} dòng'
            rows.append((c(f'../datasets/{group}/{key}'), fmt, f'{item["bytes"]:,}', f'{stats.get("records", 0):,}', source,
                         when, f'{status}, `{item["sha256"][:12]}`'))
        lines.append(tab(['Path', 'Format', 'Bytes', 'Records', 'Source', 'Time range UTC', 'Status / SHA-256 prefix'], rows))
    return '\n\n'.join(lines)


META = {
    'episode_id': 'ID annotation; nhóm episode', 'run_id': 'ID phiên khai báo',
    'kind': 'Nhãn cấp episode', 'scenario': 'Tên kịch bản', 'host': 'Host annotation',
    'start_utc': 'Bắt đầu hoạt động UTC', 'end_utc': 'Kết thúc hoạt động UTC (exclusive)',
    'collect_end_utc': 'Kết thúc thu UTC (exclusive), riêng R105 placeholder',
    'success': 'Kết quả được khai báo', 'evidence': 'Tham chiếu bằng chứng',
    'tool': 'Định danh công cụ lab', 'agent_id': 'ID agent', 'target': 'Endpoint đối tượng',
    'attacker': 'Endpoint mô phỏng', 'notes': 'Ghi chú mô tả', 'wordlist_lines': 'Số dòng cấu hình',
    'interval_sec': 'Khoảng cách khai báo, giây', 'duration_sec': 'Thời lượng khai báo, giây',
    'jitter': 'Thiết lập biến thiên, kiểm kiểu theo manifest', 'jitter_sec': 'Biến thiên, giây',
    'jitter_pct': 'Biến thiên, phần trăm', 'c2_server': 'Endpoint dịch vụ lab',
    'c2_endpoint': 'Đường dẫn dịch vụ lab',
}


def meaning(path):
    key = path.removeprefix('data.')
    leaf = key.split('.')[-1]
    if key == 'timestamp' or leaf in {'start', 'end', 'notbefore', 'notafter'}:
        return 'Thời gian; offset và producer tùy path'
    if 'stats.' in key:
        if leaf == 'uptime':
            return 'Uptime sensor, giây'
        return 'Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN'
    if leaf.startswith('pkts_'):
        return 'Packet; hướng theo hậu tố toserver/toclient'
    if leaf.startswith('bytes_'):
        return 'Byte; hướng theo hậu tố toserver/toclient'
    if leaf == 'age':
        return 'Tuổi flow, giây'
    if leaf in {'src_port', 'dest_port', 'srcport', 'dstport'}:
        return 'Cổng L4; miền 0..65535'
    if leaf in {'src_ip', 'dest_ip', 'srcip', 'dstip'}:
        return 'Địa chỉ endpoint; metadata'
    if leaf in {'app_proto', 'proto', 'event_type'}:
        return 'Enum lớp ứng dụng, giao vận hoặc subtype event'
    if leaf in {'flow_id', 'community_id', 'id', 'signature_id'}:
        return 'Định danh theo nguồn và namespace; metadata'
    if key in {'http.length', 'fileinfo.size'}:
        return 'Độ dài ứng dụng hoặc tệp, byte'
    if key == 'http.status':
        return 'Mã trạng thái HTTP'
    if key in {'rule.firedtimes', 'rule.frequency'}:
        return 'Số đếm liên quan rule; scope/chu kỳ reset cần kiểm'
    if key in {'rule.level', 'alert.severity'}:
        return 'Mức do producer/rule gán; ordinal theo nguồn'
    if key.startswith('rule.'):
        return 'Metadata rule Wazuh'
    if key.startswith(('agent.', 'manager.', 'decoder.', 'predecoder.')):
        return 'Metadata envelope Wazuh'
    if key in {'full_log', 'previous_output', 'message'}:
        return 'Văn bản nguồn; có thể chứa nội dung nhạy cảm'
    if key.startswith(('http.', 'tls.', 'ssh.', 'dns.', 'mdns.', 'snmp.', 'tftp.', 'fileinfo.')):
        return 'Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng'
    return 'Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm'


def schema(a, b, arrays):
    lines = ['**VERIFIED** cho path xuất hiện trong phạm vi profiler. JSON path dùng dấu chấm; object và array có dtype riêng. '
             'Array được thống kê như một giá trị JSON, cardinality theo cả array; array MITRE có giá trị ID/tactic/technique tại các path tương ứng. '
             'Dtype là kiểu JSON/Python quan sát. `abs/null/empty` tách field vắng, null và chuỗi/mảng/object trống; '
             'missing% là tỷ lệ hợp của ba trường hợp trên số record cùng subtype được profile. '
             'Distinct bỏ null, bao gồm giá trị rỗng và chặn trên mỗi path ở >1.024 bằng digest 96-bit. '
             'Dải theo thứ tự `min / p05 / p50 / p95 / max`, với int/float dùng giá trị, str/list dùng độ dài. '
             'Min/max **VERIFIED** trong mẫu đã profile; quantile **ESTIMATED** bằng reservoir. '
             'Ví dụ số là min quan sát nếu chỉ numeric; ví dụ kiểu/định danh là ký hiệu đã che. '
             'Mục 9 có record thực đã rút gọn. Giá trị object/trường sâu có dtype riêng. '
             'Hàng `stats` là mẫu systematic 1/64, nên path hiếm ngoài mẫu còn UNKNOWN.']
    regular = a['schemas']['raw']['fields']
    lines.append('Để tránh lặp dictionary, bảng raw chứa toàn bộ path của raw; hai scope còn lại '
                 'liệt kê path mới hoặc khác tập dtype theo subtype. JSON tổng hợp của script chứa số liệu theo scope '
                 'cho cả các path trùng. Subtype khác nhau có mẫu số riêng.')
    for scope in ('raw', 'snapshot_explicit', 'embedded_eve'):
        data = a['schemas'][scope]
        source = {'raw': 'raw EVE / Wazuh', 'snapshot_explicit': 'snapshot phần đọc trực tiếp',
                  'embedded_eve': 'raw Wazuh full_log'}[scope]
        lines.append(f'### {source}')
        lines.append('Số trường quan sát hoặc đi vào profile theo subtype: ' + ', '.join(
            f'{k}={len(v)}' for k, v in sorted(data['fields'].items())) + '.')
        for kind, fields in data['fields'].items():
            n = data['profiled'][kind]
            if scope != 'raw':
                baseline = regular.get(kind, {})
                fields = {k: v for k, v in fields.items()
                          if k not in baseline or set(v[0]) != set(baseline[k][0])}
                if not fields:
                    continue
            lines.append(f'<details>\n<summary>{kind} — {len(fields)} paths, {n:,}/{data["counts"][kind]:,} records profiled</summary>')
            rows = []
            for name, (counts, distinct, desc) in fields.items():
                types = {k: v for k, v in counts.items() if k not in ('empty', 'nan', 'inf')}
                absent = n - sum(types.values())
                null, empty = counts.get('NoneType', 0), counts.get('empty', 0)
                example = ('`<redacted>`' if 'str' in types else '`[...]`' if 'list' in types else
                           '`{...}`' if 'dict' in types else c(desc[0]) if desc else '—')
                rows.append((c(name), compact(types), meaning(name), f'{pct(absent + null + empty, n)} ({absent}/{null}/{empty})',
                             distinct, example, ' / '.join(map(str, desc)) or '—', source,
                             f'{counts.get("nan", 0)}/{counts.get("inf", 0)}'))
            lines.append(tab(['Field', 'Dtype=count', 'Meaning/unit', 'Missing% (abs/null/empty)', 'Cardinality', 'Example',
                              'Min/p05/p50/p95/Max', 'Source', 'NaN/Inf'], rows))
            lines.append('</details>')
    lines.append('### Metadata ground truth và run manifest')
    rows = []
    meta = b['metadata']
    for label, fields in meta['fields'].items():
        n = meta['counts'][label]
        for name, (counts, distinct, _) in fields.items():
            dt = {k: v for k, v in counts.items() if k not in ('empty', 'nan', 'inf')}
            absent = n - sum(dt.values())
            null, empty = counts.get('NoneType', 0), counts.get('empty', 0)
            example = {'kind': '`attack`', 'scenario': '`network_service_scanning`', 'success': '`no`',
                       'collect_end_utc': '`THAY_COLLECT_END` (invalid)'}.get(name, '<đã che>')
            rows.append((c(name), compact(dt), META.get(name, 'Metadata lab'),
                         f'{pct(absent+null+empty, n)} ({absent}/{null}/{empty})', distinct, example, c(label)))
    lines.append(tab(['Field', 'Dtype', 'Meaning/unit', 'Missing% (abs/null/empty)', 'Cardinality', 'Example', 'Source'], rows))
    lines.append('### Path trong phần tử mảng')
    lines.append('`[]` nghĩa một phần tử trong mảng. N là số record cùng subtype; một record có thể có nhiều phần tử. '
                 'Missing% ở đây là record không có path phần tử, không đồng nghĩa thiếu trường mảng mẹ. '
                 'Path mảng được lấy từ profiler trên. Không hiển thị nội dung phần tử chuỗi.')
    for scope, values in arrays['schemas'].items():
        rows = []
        for kind, fields in values['paths'].items():
            n = values['counts'][kind]
            for path, (present, (counts, distinct, desc)) in fields.items():
                example = '`<redacted>`' if 'str' in counts else '`{...}`' if 'dict' in counts else c(desc[0]) if desc else '—'
                rows.append((kind, c(path), compact(counts), meaning(path), f'{pct(n-present,n)} ({present}/{n})', distinct,
                             example, ' / '.join(map(str, desc)) or '—'))
        lines.append(f'<details>\n<summary>{scope} — {len(rows)} path phần tử</summary>')
        lines.append(tab(['Subtype', 'Field', 'Dtype=count', 'Meaning/unit', 'Missing% (present/N)', 'Cardinality',
                          'Example', 'Min/p05/p50/p95/Max'], rows))
        lines.append('</details>')
    return '\n\n'.join(lines)


def quality(a, b):
    lines = []
    raw = a['raw']
    for name in ('eve', 'alerts'):
        group = [x for p, x in raw.items() if p.endswith(f'/{name}.json')]
        snapshots = [x for p, x in a['snapshots'].items() if p.endswith(f'/{name}.snapshot.jsonl')]
        stats = [x['line_stats'] for x in snapshots]
        header = ['Scope', 'Records / lines', 'Malformed / blanks / NUL / non-object', 'Timestamp invalid / inversions', 'Offsets', 'UTC range']
        rows = []
        for label, items in [('raw', group), ('snapshot đếm vật lý', stats)]:
            vt = duration_rows(items)
            offsets = Counter()
            for item in items:
                offsets.update({k[7:]: v for k, v in item.items() if k.startswith('offset_')})
            timestamp = {'min': min(x['min'] for x in items if 'min' in x), 'max': max(x['max'] for x in items if 'max' in x)}
            breakdown = ' / '.join(f'{total_field(items, k):,}' for k in ('malformed', 'blank', 'nul_padding', 'non_object'))
            ordering = ' / '.join(f'{total_field(items, k):,}' for k in ('invalid_timestamp', 'inversions'))
            rows.append((f'{name} {label}', f'{vt:,} / {total_field(items,"lines"):,}', breakdown, ordering, compact(offsets), interval(timestamp)))
        lines.append(tab(header, rows))
        covered = sum(x['prefix_bytes'] for x in snapshots)
        physical = sum(x['bytes'] for x in snapshots)
        children = {x['prefix_from'] for x in snapshots if x['prefix_from']}
        tips = [(x['run'], x['line_stats'].get('records', 0)) for x in snapshots if x['run'] not in children]
        lines.append(f'**VERIFIED {name}.** Raw duplicate canonical cùng run = {total_field(group, "duplicate_within"):,}/{duration_rows(group):,}; '
                     f'khớp với run trước = {total_field(group, "duplicate_cross_prior"):,}/{duration_rows(group):,}; '
                     f'histogram số run trong mỗi digest = {compact(a["raw_overlap"][name])}. '
                     f'Snapshot chứng minh {covered:,}/{physical:,} B tiền tố lặp ({pct(covered, physical)}), '
                     f'parse trực tiếp {sum(x["new_lines_parsed"] for x in snapshots):,} dòng; lá chuỗi: {compact(dict(tips))}. '
                     'Tổng vật lý của snapshots phản ánh số lần lưu, không phải số event độc lập. '
                     'Dòng raw khớp trong snapshot được so JSON sort keys rồi hash; số ở mục 3 đếm số lần xuất hiện trong snapshot, có thể lặp.')
    checksum = [x.get('checksum_ok') for x in raw.values() if 'checksum_ok' in x]
    error_paths = [c(k) for k, v in raw.items() if 'checksum_ok' in v and not v['checksum_ok']]
    lines.append(f'**VERIFIED checksum** {sum(checksum)}/{len(checksum)} mục khớp manifest. Sai checksum: {", ".join(error_paths) or "0"}. '
                 'Checksum chứng minh byte hiện tại khớp bản kê, provenance và nhãn vẫn cần xác minh riêng.')
    lines.append('**VERIFIED distributions** theo toàn bộ raw: ' + compact(a['schemas']['raw']['counts']) + '. '
                 'Theo `[start,end)` và `[end,collect_end)` hợp lệ gộp lại (R105 chỉ có thể đếm phần episode đã rõ): '
                 + compact(a['schemas']['raw_episode_tail']['counts']) + '. '
                 'Domain errors đã kiểm (port chuyển được sang 0..65535 và flow field int không âm): '
                 + compact(a['schemas']['raw']['domain_errors']) + '. Xem mục 5 cho null/NaN/Inf và các phân vị theo path.')
    nz = Counter()
    const = Counter()
    near = Counter()
    for kind, fields in a['schemas']['raw']['fields'].items():
        for counts, card, values in fields.values():
            nz.update({k: counts[k] for k in ('nan', 'inf') if k in counts})
            if card == 1:
                const[kind] += 1
            if len(values) == 5 and card != 1 and values[1] == values[3] and set(counts).issubset({'int', 'float'}):
                near[kind] += 1
    lines.append(f'**VERIFIED/ESTIMATED** Số path có một giá trị non-null quan sát theo subtype: {compact(const)}. '
                 f'Số path numeric có p05=p95 trong reservoir dù cardinality >1: {compact(near)}. '
                 f'NaN/Inf raw profiler: {compact(nz)}. Do array/object và từ vựng nhiều giá trị, '
                 'mục 5 dùng capped cardinality và độ dài; không chạy trích token hoặc mẫu text. '
                 'Near-duplicate Wazuh cùng run sau bỏ outer `id`/`timestamp`: '
                 f'{total_field(raw.values(), "near_wazuh_without_id_time"):,}. Đây là kiểm tra projection, không phải quy tắc xóa alert hợp lệ.')
    rows = []
    for folder, m in a['manifests'].items():
        eve = raw[f'{folder}/eve.json']
        wazuh = raw[f'{folder}/alerts.json']
        rows.append((folder.split('_')[0], *(eve['windows'].get(k, 0) for k in ('before', 'episode', 'tail', 'after_collect', 'post_end_unknown')),
                     *(wazuh['windows'].get(k, 0) for k in ('before', 'episode', 'tail', 'after_collect', 'post_end_unknown'))))
    lines.append(tab(['Run', 'EVE trước', 'EVE episode', 'EVE tail', 'EVE sau collect', 'EVE post-end chưa rõ',
                      'Wazuh trước', 'Wazuh episode', 'Wazuh tail', 'Wazuh sau collect', 'Wazuh post-end chưa rõ'], rows))
    r102 = raw['R102_scan_20261119T030144Z/eve.json']
    lines.append(f'**VERIFIED R102/R105.** R102 chiếm {pct(r102["records"],sum(x.get("records",0) for k,x in raw.items() if k.endswith("/eve.json")))} '
                 f'EVE raw, {r102["windows"]["after_collect"]:,} record sau collect end. '
                 'Timestamp raw EVE đầu đến sau mốc start khai báo. '
                 'Bảng snapshot phân loại theo mốc đã xác minh của mỗi run; `absent_raw` là canonical object chưa thấy '
                 'ở raw cùng run. R105 có thể kiểm khoảng episode, không xác định được tail dự định. '
                 'Snapshot lịch sử khác tên `R102_scan_20261119T025718Z` chỉ có Wazuh, không có manifest raw song hành.')
    lines.append(tab(['Snapshot / source', 'Window / subtype / membership counts'],
                     [(k, compact(v)) for k, v in b['snapshot_recovery'].items()]))
    embedded = a['embedded']
    flow = sum((Counter(x) for x in b['diagnostics'].values()), Counter())
    lines.append(f'**VERIFIED thời gian/đa nguồn.** {flow["embedded_in_same_run_raw_eve"]:,}/{flow["embedded_attempted"]:,} '
                 'Wazuh Suricata trong split có `full_log` trùng EVE alert cùng run theo JSON canonical. '
                 f'Đối chiếu full_log trên raw tất cả run: {compact(embedded)}. '
                 f'Trong split, {flow["flow_emit_after_end_1s"]:,}/{flow["flow_times_complete"]:,} flow emit chậm ≥1 s; '
                 f'{flow["flow_emit_after_end_60s"]:,} chậm ≥60 s; {flow["flow_start_before_episode"]:,} bắt đầu trước episode; '
                 f'{flow["flow_end_after_episode"]:,} kết thúc tại/sau episode. '
                 f'Flow sai thứ tự start/end: {flow["flow_start_end_invalid_order"]}; emit trước end: {flow["flow_emit_before_end"]}; '
                 f'thiếu timestamp thành phần: {flow["flow_times_incomplete"]}.')
    return '\n\n'.join(lines)


def label_audit(a, b):
    m, raw = a['manifests'], a['raw']
    rows, run_rows = [], []
    classes = Counter()
    success = Counter()
    for folder, v in m.items():
        for kind, label, verified_success, n in v['gt']:
            classes[label] += n
            success[verified_success] += n
        info = raw[f'{folder}/alerts.json']
        inside = sum(info['matched'].get(f'expected_rule/{p}', 0) for p in ('episode', 'tail'))
        run_rows.append((folder.split('_')[0], v['scenario'], compact({f'{kind}/{ok}': n for kind, _, ok, n in v['gt']}),
                         info.get('records', 0), inside, compact(info['rules'])))
    n = classes.total()
    for label, count in classes.items():
        rows.append((c(label), count, pct(count, n), f'{count} run vật lý; 1 ngày chung; số capture độc lập UNKNOWN',
                     '`ground_truth.csv.scenario` + `run.json.scenario`', 'Warrant cho kịch bản episode; event UNKNOWN'))
    rows.extend([(c('kind=attack'), n, '100.00%', '20 run vật lý', '`ground_truth.csv.kind`', 'Episode only'),
                 (c('benign'), 0, '0.00%', '0', 'Không có annotation benign', 'Chưa xác minh benign'),
                 *((c(f'success={k}'), count, pct(count,n), f'{count} run vật lý', '`ground_truth.csv.success`',
                    'Kết quả tự khai cấp episode') for k, count in success.items())])
    disagreements = sum(x['gt_disagree'] for x in m.values())
    folder_mismatch = [k.split('_')[0] for k, v in m.items() if not v['run_id_matches_dir']]
    match = sum(x['gt_host_matches_target'] for x in m.values())
    lines = [tab(['Raw label', 'Count', '% trên 20 episode', 'Independent groups', 'Label source', 'Reliability'], rows),
             f'**VERIFIED** {disagreements} giá trị bất đồng giữa CSV và manifest ở `run_id`, `scenario`, `start_utc`, `end_utc`; '
             f'{match}/{n} host annotation khớp target. Manifest `run_id` khác tên thư mục ở: {", ".join(folder_mismatch) or "0"}. '
             'Không ghép snapshot bằng tiền tố mã run ngắn. Cardinality ẩn danh của metadata theo lớp: ' + compact(a['groups']) + '.',
             'Bảng theo tệp raw alert. SID khớp là heuristic hành vi rule, không phải nhãn độc lập. '
             'Dùng `EXPECTED_RULE` trong script, danh sách dựa trên local_rules; đếm match trong episode/tail rõ mốc.',
             tab(['Run', 'Scenario', 'Episode kind/success', 'Alerts tổng', 'Rule match episode+tail', 'Raw `rule.id` counts'], run_rows)]
    role_rows = []
    for scenario, values in b['roles'].items():
        grouped = defaultdict(Counter)
        for key, n in values.items():
            kind, _, role = key.split('/') if not key.startswith('wazuh/') else key.rsplit('/', 2)
            if kind in ('flow', 'http', 'tls', 'alert', 'wazuh/suricata', 'wazuh/sshd'):
                grouped[kind][role] += n
        role_rows.extend((scenario, kind, v.total(), compact(v)) for kind, v in grouped.items())
    lines.append('**VERIFIED** đối soát vai trò endpoint trong dry run, gộp episode và tail. '
                 '`attacker_target` và `target_attacker` là hai hướng theo manifest; `ssh_src_agent` so nguồn SSH với endpoint '
                 'và agent manifest. Trùng endpoint/timing chỉ hỗ trợ đối soát, không chứng minh event label.')
    lines.append(tab(['Scenario', 'Subtype', 'N', 'Endpoint-role counts'], role_rows))
    return '\n\n'.join(lines)


def samples(b):
    lines = ['Ví dụ dưới đây lấy record thật theo thứ tự trong 19 run/cửa sổ. '
             'Chỉ giữ allowlist cột và che port/ID/endpoint/user; `0` ở port/ID là sentinel che, không phải số đo. '
             '`rule-selected` nghĩa SID trùng họ trong manifest, còn `unadjudicated` chưa có nhãn event. Không có mẫu benign đã xác minh.']
    for kind, examples in b['examples'].items():
        if not examples:
            continue
        lines.append(f'**{kind}** — ' + ', '.join(f'{run} ({tag})' for run, tag, _ in examples) + '.')
        lines.append('```jsonl\n' + '\n'.join(json.dumps(value, ensure_ascii=False, separators=(',', ':'))
                                             for _, _, value in examples) + '\n```')
    return '\n\n'.join(lines)


def coverage(a):
    first = ['proto', 'app_proto', 'src_ip', 'dest_ip', 'src_port', 'dest_port', 'flow.pkts_toserver',
             'flow.pkts_toclient', 'flow.bytes_toserver', 'flow.bytes_toclient', 'flow.age', 'candidate_counters_4',
             'candidate_flow_6']
    second = ['http.http_method', 'http.status', 'http.length', 'tls.version', 'rule.id', 'rule.level', 'rule.firedtimes',
              'rule.groups', 'rule.mitre.id', 'candidate_triage_3']
    lines = ['**VERIFIED archive.** Mỗi ô là `số record / N (phần trăm)` có giá trị; riêng contract yêu cầu đúng kiểu/miền. '
             '`candidate_flow_6` và `candidate_counters_4` đo sự hiện diện/kiểu field, '
             'contract flow còn cần gate `event_type=flow`. `candidate_triage_3` đo `rule.level + rule.firedtimes + decoder.name`. '
             '`stats` là control plane và không đi vào route scoring. Snapshot scope là phần đã parse trực tiếp sau bỏ prefix. '
             'Tên `src_ip`/`src_port` ở Wazuh là `data.src_ip`/`data.src_port`, không tính SSH alias.']
    for columns, caption in [(first, 'Envelope mạng / flow'), (second, 'Ứng dụng và rule')]:
        rows = []
        for scope in ('raw', 'raw_episode_tail', 'snapshot_explicit', 'embedded_eve'):
            data = a['schemas'][scope]
            for kind, n in data['counts'].items():
                if kind == 'stats':
                    continue
                sub = data['coverage'].get(kind, {})
                rows.append((f'{scope}/{kind}', f'{n:,}', *[f'{sub.get(k, 0):,} ({pct(sub.get(k, 0), n)})' for k in columns]))
        lines.append(f'### {caption}')
        lines.append(tab(['Subtype/scope', 'N', *map(c, columns)], rows))
    rows = []
    for source, kind, fields in [('raw', 'wazuh/sshd', ('data.srcip', 'data.srcport', 'decoder.name', 'predecoder.program_name', 'agent.id')),
                                  ('raw', 'wazuh/suricata', ('data.timestamp', 'data.flow_id', 'full_log', 'decoder.name', 'agent.id'))]:
        data = a['schemas'][source]
        n = data['counts'][kind]
        for key in fields:
            counts = data['fields'][kind].get(key, [{}, 0])[0]
            valid = sum(v for t, v in counts.items() if t not in ('NoneType', 'empty', 'nan', 'inf')) - counts.get('empty', 0)
            rows.append((kind, c(key), n, valid, pct(valid, n), compact(counts)))
    lines.append(tab(['Raw Wazuh subtype', 'Path', 'N', 'Có giá trị', 'Coverage', 'Dtype=count'], rows))
    return '\n\n'.join(lines)


def split(a, b):
    rows = []
    for split_name, runs in b['split'].items():
        aggregate = Counter()
        for label, mapping in b['split_counts'].items():
            part, clazz = label.split('/')
            if part != split_name:
                continue
            wazuh = sum(n for k, n in mapping.items() if k.startswith('wazuh/'))
            eve = sum(n for k, n in mapping.items() if not k.startswith('wazuh/') and k != 'sid_match')
            matched = [p.split('_')[0] for p, v in a['manifests'].items() if v['scenario'] == clazz and p.split('_')[0] in runs]
            aggregate.update(groups=len(matched), eve=eve, flow=mapping.get('flow', 0), wazuh=wazuh, sid=mapping.get('sid_match', 0))
            rows.append((part, clazz, ', '.join(matched), len(matched), eve, mapping.get('flow', 0), wazuh, mapping.get('sid_match', 0)))
        rows.append((split_name, 'Tổng', ', '.join(runs), aggregate['groups'], aggregate['eve'], aggregate['flow'],
                     aggregate['wazuh'], aggregate['sid']))
    lines = ['**VERIFIED dry run.** Split temporal *trong mỗi kịch bản*, 11/4/4 group (57,9%/21,1%/21,1%). '
             'Quarantine R105 vì mốc collect lỗi. Dữ liệu chỉ có một ngày và cùng lab; '
             'thứ tự thời gian toàn cục strict sẽ làm mất lớp do chạy theo block. '
             'Đếm dòng trong `[start,collect_end)` theo timestamp producer. Nhãn cột scenario là của run, '
             'số dòng là lượng telemetry chứ chưa có target event. Scan validation không có alert; '
             'test scan có alert nhưng không có SID match kỳ vọng. R102 giữ ở train thử và cần reclip/xác minh. '
             'Các mẫu 70/15/15 thực sự khả thi cần thêm group độc lập.']
    lines.append(tab(['Split', 'Scenario manifest', 'Run', 'Run groups', 'EVE records', 'EVE flow', 'Wazuh alerts', 'SID match'], rows))
    rows = [(k, *v) for k, v in b['overlap'].items()]
    lines.append('**VERIFIED overlap** bằng canonical JSON/BLAKE2b-128, hoặc projection định nghĩa trong `dataset_checks.py`. '
                 'Flow behavior equality dùng `proto`, `app_proto`, 4 counter, `age`, `state`, '
                 'không phải bằng chứng hai record là cùng event. Counts hai phía có thể khác vì projection nhiều-một.')
    lines.append(tab(['Source / method / splits', 'Distinct shared keys', 'Shared left rows', 'Shared right rows', 'N left', 'N right'], rows))
    times = {k.split('_')[0]: tuple(datetime.fromisoformat(t) for t in v['time'])
             for k, v in a['manifests'].items() if v['time'][2] != 'THAY_COLLECT_END'}
    overlap = []
    gaps = []
    split_by = {r: s for s, runs in b['split'].items() for r in runs}
    for (left, ta), (right, tb) in itertools.combinations(times.items(), 2):
        common = (min(ta[2], tb[2]) - max(ta[0], tb[0])).total_seconds()
        if common > 0:
            overlap.append(f'{left}/{right} {common:g} s')
        if common <= 0 and split_by[left] != split_by[right] and common >= -120:
            gaps.append(f'{left}/{right} {-common:g} s')
    lines.append('**VERIFIED interval check.** Giao các cửa sổ collect có mốc hợp lệ: '
                 + (', '.join(overlap) or '0') + '. Các khoảng cách không quá 120 s xuyên split: '
                 + (', '.join(gaps) or '0') + '. Trước fit chính thức, purge phần thời gian chung '
                 'và embargo cho mọi feature state qua ranh giới; số ở bảng là dry run trước purge.')
    lines.append('Record raw thực trong đoạn giao: ' + ', '.join(
        f'{run}: {compact(b["overlap_collections"].get(run, {}))}' for run in ('R103', 'R104')) + '.')
    return '\n\n'.join(lines)


def assemble(a, b, arrays):
    raw = a['raw']
    eve_n = duration_rows([x for p, x in raw.items() if p.endswith('/eve.json')])
    wazuh_n = duration_rows([x for p, x in raw.items() if p.endswith('/alerts.json')])
    largest = a['snapshots']['R405_gapis_20261119T152018Z/eve.snapshot.jsonl']['line_stats']['records']
    raw_flow = a['schemas']['raw']['counts']['flow']
    typed_flow = a['schemas']['raw']['coverage']['flow']['candidate_flow_6']
    triage_n = sum(x.get('candidate_triage_3', 0) for k, x in a['schemas']['raw']['coverage'].items() if k.startswith('wazuh/'))
    r102 = raw['R102_scan_20261119T030144Z/eve.json']
    r105 = raw['R105_scan_20261119T033143Z/eve.json']
    physical_eve = sum(x['line_stats']['records'] for k, x in a['snapshots'].items() if '/eve.' in k)
    physical_wazuh = sum(x['line_stats']['records'] for k, x in a['snapshots'].items() if '/alerts.' in k)
    memory_rows = []
    for label, n, d in [('Pilot Wazuh, trần tất cả raw alert', wazuh_n, 24), ('Raw EVE flow toàn corpus', raw_flow, 16),
                         ('Snapshot EVE lớn nhất, giả định mọi record là row', largest, 16), ('Nhầm ghép mọi bản snapshot EVE', physical_eve, 16),
                         ('ETL batch', 10_000, 24), ('Inference batch', 512, 24)]:
        memory_rows.append((label, f'{n:,}', d, 'float32', f'{n*d*4:,}', f'{n*d*4/1024**2:.2f}'))
    flow_n_split = sum(v.get('flow', 0) for v in b['split_counts'].values())
    dominant = b['split_counts']['train/network_service_scanning']['flow']
    summary = '\n'.join([
        '1. **VERIFIED** 20 episode, bốn `scenario` mỗi lớp 5, tất cả `kind=attack`. Không có benign hoặc nhãn event/alert được xác minh.',
        f'2. **VERIFIED** Raw có {eve_n:,} EVE và {wazuh_n:,} Wazuh alert. Snapshot EVE là chuỗi bản sao tích lũy; '
        f'đếm {physical_eve:,} record vật lý sẽ lặp lịch sử. Wazuh alert còn bọc EVE, tạo trùng đa nguồn.',
        f'3. **VERIFIED** Contract EVE flow 6 field đạt {typed_flow:,}/{raw_flow:,} trên raw flow. '
        f'Triage 3 field đạt {triage_n:,}/{wazuh_n:,} trên raw Wazuh alert. Đây là coverage archive; index và schema live mới UNKNOWN.',
        f'4. **VERIFIED** R102 có {r102["records"]:,} EVE quá lệch quy mô; R105 mang placeholder `THAY_COLLECT_END`. '
        'Split dry run 11/4/4 thiếu alert scan trong validation và mọi run đến từ một ngày lab.',
        '5. **VERIFIED/INFERRED** Một worker streaming đủ để khảo sát. Mô hình nhỏ có chi phí matrix thấp; '
        'các blocker ra quyết định là nhãn độc lập, nhóm đủ đa dạng và replay theo nguồn thật.'])
    memory = '\n\n'.join([
        f'**VERIFIED audit peak RSS** {a["peak_rss_kib"]:,} KiB ({a["peak_rss_kib"]/1024:.1f} MiB) script chính '
        f'trong {a["elapsed_s"]:.2f} s ({a["raw_elapsed_s"]:.2f} s raw); {b["peak_rss_kib"]:,} KiB '
        f'({b["peak_rss_kib"]/1024:.1f} MiB) split/phục hồi trong {b["elapsed_s"]:.2f} s; '
        f'{arrays["peak_rss_kib"]:,} KiB trong {arrays["elapsed_s"]:.2f} s kiểm tra array paths. '
        'RSS gồm Python, bounded hashes và dữ liệu thống kê, không phải RAM training.',
        '**ESTIMATED** `N × D × 4 B`, dense float32. `D=24` là ngân sách giả định cho triage đã mã hóa '
        '(decoder categories + causal counts + số hữu hạn missing flags), `D=16` cho flow. '
        'Số row là trần chọn feature, chưa có label event. Solver có thể chuyển float64 và nhân bản matrix. '
        'Dùng 2–4 lần matrix làm khoảng dự trù biến đổi/solver đơn giản, cộng runtime, categorical encoding, buffers và model. '
        'Đo lại RSS để kiểm thỏa ngân sách.',
        tab(['Population giả định', 'N', 'D', 'Dtype', 'Bytes', 'MiB input'], memory_rows),
        f'Flow dry run chứa {flow_n_split:,} row, riêng train scan {dominant:,} ({pct(dominant,flow_n_split)} tổng flow). '
        'Matrix flow raw có thể vừa RAM. Ngân sách thực tế bị chi phối bởi chất lượng nhãn, mất cân bằng nhóm và kiểu dữ liệu khi parse/split. '
        'Full training trên ma trận đã chọn nhỏ khả thi về RAM dự kiến. Full snapshot không có lợi ích làm nguồn training độc lập.'])
    repro = (f'Run hoàn tất parse {total_field(raw.values(), "lines"):,} dòng raw JSONL và '
             f'{sum(v["new_lines_parsed"] for v in a["snapshots"].values()):,} dòng snapshot trực tiếp, '
             f'đếm cả prefix đã xác minh thành {sum(v["line_stats"]["lines"] for v in a["snapshots"].values()):,} '
             'dòng JSONL vật lý. 20 `run.json`, 20 CSV và 20 checksum manifests cũng được đọc. '
             'Hai lần chuẩn bị trước chạy hoàn tất có lỗi bộ đếm `Counter.update` và một phiên bị dừng mã 143. '
             'Bản hoàn tất thay thế bằng gán từng giá trị và profile `stats` theo bước 64. '
             'Probe ban đầu thử parse `run.json` theo từng dòng và phát hiện đây là JSON object nhiều dòng. '
             'Sandbox ban đầu báo `bwrap: loopback` và các lệnh shell cần quyền escalation. '
             'Đọc ảnh Threat Hunting qua trình xem ảnh cục bộ. Không xuất log gốc khỏi máy.')
    handoff = {
        'dataset_paths': ['../datasets/raw/<run>/{eve.json,alerts.json,run.json,ground_truth.csv,SHA256SUMS}',
                          '../datasets/snapshots/<capture>/{eve.snapshot.jsonl,alerts.snapshot.jsonl}'],
        'record_counts': {'raw_eve': eve_n, 'raw_wazuh': wazuh_n, 'episode': 20, 'snapshot_eve_physical': physical_eve,
                          'snapshot_wazuh_physical': physical_wazuh},
        'sample_unit': {'ground_truth': 'episode', 'triage': 'Wazuh alert hoặc incident group', 'network': 'emitted EVE flow'},
        'label_column': 'ground_truth.csv.kind + ground_truth.csv.scenario; event/triage label UNKNOWN',
        'label_values': {'kind': ['attack'], 'scenario': sorted({x['scenario'] for x in a['manifests'].values()}),
                         'success': ['yes', 'no'], 'confirmed_benign': 0},
        'label_provenance': 'Lab scenario manifest cấp episode; Wazuh SID weak suggestion; chưa có adjudication event độc lập',
        'independent_group_count': {'physical_run_keys': 20, 'usable_dry_run_keys': 19, 'episode_days': 1,
                                    'independent_sites_or_captures': 'UNKNOWN'},
        'split_keys': 'incident + capture/day/site + UTC; dự kiến 70/15/15, dry run 11/4/4; quarantine R105; reclip R102',
        'usable_features': {'triage': ['rule.level (baseline)', 'rule.firedtimes (conditional)', 'decoder.name', 'causal counts'],
                            'flow': ['proto', 'flow.pkts_toserver', 'flow.pkts_toclient', 'flow.bytes_toserver',
                                     'flow.bytes_toclient', 'flow.age']},
        'incompatible_features': ['flow completion counters from Wazuh alerts', 'ground_truth and run metadata at inference',
                                  'identity/signatures/text/MITRE for behavioral detection'],
        'inference_source': 'Wazuh alert stream đã xác minh qua export mới; EVE trực tiếp khi làm flow; live index UNKNOWN',
        'feature_coverage': {'raw_flow_6': [typed_flow, raw_flow], 'raw_triage_3': [triage_n, wazuh_n], 'live': 'UNKNOWN'},
        'available_ram': {'initial_bytes': 3480088576, 'actual_inference_host': 'UNKNOWN'},
        'recommended_task': 'Actionable alert triage, conditional on independent adjudication with positive and negative groups',
        'recommended_model_candidates': ['L2 Logistic Regression', 'SGDClassifier log-loss partial_fit', 'small DecisionTree after baseline'],
        'fallback': 'Read-only replay, schema coverage and rule/severity ranking without a learned score',
        'verdict': 'CONDITIONAL GO triage; NO-GO detector, multiclass and anomaly on present labels',
        'blockers': ['actionable/non-actionable independent labels', 'confirmed benign and event join for detection',
                     'new replay and actual Wazuh index/source', 'single lab/day and R105/R102 provenance'],
    }
    return {'SUMMARY': summary, 'INVENTORY': inventory(a), 'SCHEMA': schema(a, b, arrays), 'QUALITY': quality(a, b),
            'LABELS': label_audit(a, b), 'SAMPLES': samples(b), 'COVERAGE': coverage(a), 'SPLIT': split(a, b),
            'MEMORY': memory, 'REPRO': repro, 'HANDOFF': '```json\n' + json.dumps(handoff, ensure_ascii=False, indent=2) + '\n```'}


def main():
    a, b, arrays = [json.loads(Path(item).read_bytes()) for item in sys.argv[1:4]]
    for key, content in assemble(a, b, arrays).items():
        print(f'<!-- {key} -->\n{content}\n<!-- /{key} -->\n')


if __name__ == '__main__':
    main()

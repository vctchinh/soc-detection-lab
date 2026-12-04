#!/usr/bin/env python3
"""Render self-contained evidence fragments from the UNSW audit JSON files."""

from collections import Counter
import json
from pathlib import Path
import sys

from unsw_audit import CORE, FLOAT, LARGE, SMALL, TEXT

T = 'declared_test'
E = 'declared_train'

# Meanings are paraphrased from the local metadata or the documented producer.
DICT = {
    'id': ('ID dòng export', 'Không có trong metadata gốc'),
    'dur': ('Thời lượng record, giây theo ngữ nghĩa Argus', 'dur'),
    'proto': ('Giao thức transaction, enum', 'proto'),
    'service': ('Dịch vụ, enum; dấu `-` là giá trị gốc', 'service'),
    'state': ('Trạng thái theo giao thức, enum', 'state'),
    'spkts': ('Packet src→dst', 'Spkts'), 'dpkts': ('Packet dst→src', 'Dpkts'),
    'sbytes': ('Byte src→dst theo exporter', 'sbytes'), 'dbytes': ('Byte dst→src theo exporter', 'dbytes'),
    'rate': ('Tốc độ packet/giây; công thức exporter chưa có', 'Không có trong metadata gốc; Argus + kiểm nghiệm'),
    'sttl': ('TTL hướng đi, số hop còn lại', 'sttl'), 'dttl': ('TTL hướng về, số hop còn lại', 'dttl'),
    'sload': ('Bit/giây hướng đi', 'Sload'), 'dload': ('Bit/giây hướng về', 'Dload'),
    'sloss': ('Packet truyền lại hoặc bị bỏ chiều đi theo producer', 'sloss'),
    'dloss': ('Packet truyền lại hoặc bị bỏ chiều về theo producer', 'dloss'),
    'sinpkt': ('Khoảng cách packet hướng đi, ms', 'Sintpkt'), 'dinpkt': ('Khoảng cách packet hướng về, ms', 'Dintpkt'),
    'sjit': ('Jitter hướng đi, ms', 'Sjit'), 'djit': ('Jitter hướng về, ms', 'Djit'),
    'swin': ('TCP window quảng bá hướng đi, byte trước scale nếu lấy trường 16-bit', 'swin'),
    'dwin': ('TCP window quảng bá hướng về, cùng caveat', 'dwin'),
    'stcpb': ('TCP sequence base hướng đi, số nguyên 32-bit', 'stcpb'),
    'dtcpb': ('TCP sequence base hướng về, số nguyên 32-bit', 'dtcpb'),
    'tcprtt': ('Thời gian setup TCP = SYN-ACK wait + ACK wait, giây suy ra từ ngữ nghĩa elapsed', 'tcprtt'),
    'synack': ('SYN → SYN-ACK, giây suy ra', 'synack'), 'ackdat': ('SYN-ACK → ACK, giây suy ra', 'ackdat'),
    'smean': ('Mean size packet hướng đi, byte/packet', 'smeansz'), 'dmean': ('Mean size packet hướng về, byte/packet', 'dmeansz'),
    'trans_depth': ('Độ sâu pipeline giao dịch HTTP, count', 'trans_depth'),
    'response_body_len': ('Độ dài nội dung phản hồi HTTP không nén, byte', 'res_bdy_len'),
    'ct_srv_src': ('Số connection cùng service/source trong 100 connection', 'ct_srv_src'),
    'ct_state_ttl': ('Số connection theo state và khoảng TTL; bucket/timing chưa xác minh', 'ct_state_ttl'),
    'ct_dst_ltm': ('Số connection cùng destination trong 100 connection', 'ct_dst_ltm'),
    'ct_src_dport_ltm': ('Số connection cùng source/destination port trong 100 connection', 'ct_src_dport_ltm'),
    'ct_dst_sport_ltm': ('Số connection cùng destination/source port trong 100 connection', 'ct_dst_sport_ltm'),
    'ct_dst_src_ltm': ('Số connection cùng cặp destination/source trong 100 connection', 'ct_dst_src_ltm'),
    'is_ftp_login': ('Cờ FTP login theo metadata; domain thực tế có giá trị ngoài nhị phân', 'is_ftp_login'),
    'ct_ftp_cmd': ('Số flow có lệnh FTP', 'ct_ftp_cmd'),
    'ct_flw_http_mthd': ('Số flow có HTTP method được xét', 'ct_flw_http_mthd'),
    'ct_src_ltm': ('Số connection cùng source trong 100 connection', 'ct_src_ ltm'),
    'ct_srv_dst': ('Số connection cùng service/destination trong 100 connection', 'ct_srv_dst'),
    'is_sm_ips_ports': ('Cờ nguồn và đích cùng IP và cùng port', 'is_sm_ips_ports'),
    'attack_cat': ('Nhãn loại attack hoặc `Normal`', 'attack_cat'), 'label': ('0 normal, 1 attack', 'Label'),
}


def table(header, rows):
    lines = ['| ' + ' | '.join(header) + ' |', '| ' + ' | '.join('---' for _ in header) + ' |']
    lines.extend('| ' + ' | '.join(str(v).replace('|', '\\|') for v in row) + ' |' for row in rows)
    return '\n'.join(lines)


def f(v):
    if v is None:
        return '—'
    if isinstance(v, float):
        return f'{v:.8g}'
    return f'{v:,}' if isinstance(v, int) else str(v)


def pc(v, n):
    if not n:
        return '—'
    precision = 3 if 0 < v/n < .0001 or .9999 < v/n < 1 else 2
    return f'{100*v/n:.{precision}f}%'


def count(v, n):
    return f'{v:,} ({pc(v, n)})'


def many(d):
    return ', '.join(f'{k}={f(v)}' for k, v in d.items()) or '0'


def inventory(d):
    p = d['public']
    m = d['metadata']
    rows = [(f'`../datasets/public/UNSW/{p[s]["file"]}`', 'CSV UTF-8 BOM', f(p[s]['bytes']), f(p[s]['n']), 45,
             'UNSW public, ' + ('Train*' if s == T else 'Test*'), 'UNKNOWN', csum(p[s])) for s in (T, E)]
    rows.append(('`../datasets/public/UNSW/NUSW-NB15_features.csv`', 'CSV CP1252', f(m['bytes']), m['n'], len(m['columns']),
                 'UNSW public, feature metadata', '—', csum(m)))
    raw_n = {stem: sum(x['n'] for kind, x in d['local']['coverage'].items()
                      if kind.startswith('wazuh/') == (stem == 'alerts')) for stem in ('eve', 'alerts')}
    for stem, source, size in [('eve', 'Suricata raw', 89899444), ('alerts', 'Wazuh raw', 1268173)]:
        rows.append((f'`../datasets/raw/<run>/{stem}.json`', 'JSONL (20 tệp)', f(size), f(raw_n[stem]),
                     'Nested', source, '19/11/2026 UTC', 'Đọc lại; SHA từng file ở audit trước'))
    rows.append(('`../datasets/raw/<run>/{run.json,ground_truth.csv,SHA256SUMS}`', 'JSON/CSV/text',
                 '9,324 + 4,261 + 6,220', '20 manifest run / 20 episode / 80 checksum', 'Theo metadata', 'Lab',
                 '19/11/2026 UTC', 'Run manifest đọc lại; nhãn/checksum từ audit trước'))
    rows.append(('`../datasets/snapshots/`', 'JSONL', 'Xem audit trước', '—', '—', 'Lịch sử tích lũy', '—', 'Không đọc trong audit bổ sung'))
    return table(['Path', 'Format', 'Bytes', 'Số record', 'Cột', 'Nguồn/vai trò', 'Time range', 'SHA-256 / trạng thái'], rows)


def csum(item):
    return f'`{item["sha256"]}`'


def schema(d):
    p = d['public']
    fields = []
    distributions = []
    for key in d['header']:
        a, b = (p[s]['fields'][key] for s in (T, E))
        model_type = 'str' if key in TEXT else 'float64 parsed' if key in FLOAT else 'int parsed'
        issues = lambda z: sum(z['flags'].get(k, 0) for k in ('missing','nan','inf','invalid'))
        meaning, meta = DICT[key]
        metadata_types = dict(d['metadata']['fields'])
        typ = metadata_types.get(meta, '—')
        meta = f'{meta} ({typ})' if typ != '—' else meta
        examples = ', '.join(sorted(a['categories'], key=a['categories'].get, reverse=True)[:3]) if key in TEXT else f(a['min'])
        fields.append((f'`{key}`', model_type, meaning, f'{pc(issues(a),p[T]["n"])} / {pc(issues(b),p[E]["n"])}',
                       f'{f(a["distinct"])} / {f(b["distinct"])}', examples, meta))
        if a['n'] and b['n']:
            def qs(x):
                q = x['quantiles']
                return ' / '.join(f(v) for v in (x['min'], q[0], q[2], q[4], q[5], x['max']))
            distributions.append((f'`{key}`', qs(a), qs(b), f'{f(a["flags"].get("zero",0))} / {f(b["flags"].get("zero",0))}'))
    return '\n\n'.join([
        '**VERIFIED** Header hai split giống nhau, 45 cột. Bảng dùng thứ tự vật lý trong CSV. '
        'Cột Source chỉ tên/dtype khai báo trong `NUSW-NB15_features.csv`; đây là metadata bản gốc. '
        'Tên alias thống nhất theo split. `smeansz/dmeansz`, `Sintpkt/Dintpkt`, `res_bdy_len`, `ct_src_ ltm` và `Label` '
        'được chuẩn hóa theo cột hiện có. Các cột `_ip`, port và timestamp chỉ ở metadata được nêu trong mục 10. '
        'Cardinality đo trên giá trị đã parse, cap 4.096 giá trị riêng/cột/split. Missing% gộp missing, NaN, Inf và lỗi kiểu.',
        table(['Field','Dtype đọc','Ý nghĩa / đơn vị','Missing% Train* / Test*','Distinct Train* / Test*','Ví dụ đại diện','Nguồn metadata'], fields),
        'Dải số hoặc chiều dài chuỗi. Min/max đo toàn bộ, p01/p50/p95/p99 **ESTIMATED** bằng reservoir (seed 6179, 4.096 giá trị/cột/split). '
        'Zero là số 0 thật trong CSV, chưa suy diễn zero có nghĩa không áp dụng cho TTL/window/handshake.',
        table(['Field','Train* min / p01 / p50 / p95 / p99 / max','Test* min / p01 / p50 / p95 / p99 / max','Zero Train* / Test*'], distributions)
    ])


def quality(d):
    result = []
    p = d['public']
    rows = []
    for role, alias in [(T,'Train*'), (E,'Test*')]:
        item = p[role]
        probs = Counter()
        for value in item['fields'].values():
            probs.update({key: v for key, v in value['flags'].items() if key in ('missing','nan','inf','invalid','negative')})
        rows.append((alias, f(item['n']), f(item['n']*len(d['header'])), *(f(probs[k]) for k in ('missing','nan','inf','invalid','negative')),
                     f(item['counts'].get('width_error',0)), f(item['counts'].get('outer_space_cells',0))))
    result.append(table(['Split','Rows','Cells','Missing','NaN','Inf','Invalid dtype','Negative numeric','Width errors','Whitespace cells'],rows))
    result.append('CSV được đọc bằng strict parser `utf-8-sig`; metadata CP1252. “Missing” gồm chuỗi rỗng hoặc sentinel NULL/None/NA/N/A. '
                  '`service="-"` giữ như danh mục có nghĩa theo metadata. Đếm negative trên numeric đã parse. '
                  'Không có timestamp/source/capture trong schema split, nên không thử time-order theo `id`.')
    for role, alias in [(T,'Train*'), (E,'Test*')]:
        item = p[role]
        idfield = item['fields']['id']
        result.append(f'**{alias}.** `id` từ {f(idfield["min"])} đến {f(idfield["max"])}, '
                      f'{item["counts"].get("id_duplicate",0)} duplicate, {item["counts"].get("id_nonconsecutive",0)} bước không liên tiếp. '
                      f'`service=-` {count(item["fields"]["service"]["categories"].get("-",0),item["n"])}. '
                      'Protocol phổ biến: ' + many(dict(sorted(item['fields']['proto']['categories'].items(), key=lambda x:-x[1])[:8])) + '. '
                      'State toàn bộ: ' + many(item['fields']['state']['categories']) + '. '
                      'Service toàn bộ: ' + many(item['fields']['service']['categories']) + '.')
    result.append('**Outlier.** Dùng Tukey fences từ Q1/Q3 reservoir, sau đó đếm chính xác số dòng ngoài các fence đã ước tính. '
                  'IQR=0 bị loại riêng để tránh đánh dấu toàn bộ nonzero hợp lệ là outlier. '
                  'Không xóa/winsorize dữ liệu nguồn; threshold preprocessing học từ train nếu chạy benchmark sau.')
    out = []
    for key in d['header']:
        if key in TEXT or key in ('id','label'):
            continue
        values = []
        for s in (T,E):
            it = p[s]
            fence = it['tukey_fences'].get(key)
            stat = it['fields'][key]
            values.append(f'{count(it["tukey_outside"].get(key,0),stat["n"])} [{f(fence[0])}, {f(fence[1])}]' if fence else
                          f'IQR=0; zero {count(stat["flags"].get("zero",0),stat["n"])}')
        out.append((f'`{key}`', *values))
    result.append(table(['Feature','Train* outlier/count (%) [fence]','Test* outlier/count (%) [fence]'],out))
    result.append('**Kiểm công thức và miền.** `abs_tol=1e-5`, `rel_tol=1e-4` mặc định. '
                  'Mean kiểm làm tròn integer và sai số nửa byte. `tcprtt` tolerance 2 µs. '\
                  'Tỷ lệ có mẫu số theo số dòng đủ điều kiện. Kết quả quan hệ số học trong CSV, không xác lập công thức exporter.')
    metrics = []
    for key in p[T]['formulas']:
        if key.endswith(':match'):
            base = key.removesuffix(':match')
            metrics.append((base, *(f'{f(p[s]["formulas"].get(key,0))}/{f(p[s]["formulas"].get(base+":n",0))} '
                                   f'({pc(p[s]["formulas"].get(key,0),p[s]["formulas"].get(base+":n",0))})' for s in (T,E))))
        elif not key.endswith(':n'):
            metrics.append((key, *(f(p[s]['formulas'].get(key,0)) for s in (T,E))))
    result.append(table(['Probe','Train*','Test*'], metrics))
    return '\n\n'.join(result)


def labels(d):
    p = d['public']
    rows = []
    for key, n in p[T]['labels'].items():
        if key not in ('0','1'):
            continue
        rows.append((f'label={key}', *(count(p[s]['labels'][key], p[s]['n']) for s in (T,E))))
    for key in sorted(set(p[T]['categories']) | set(p[E]['categories'])):
        rows.append((key, *(count(p[s]['categories'].get(key,0),p[s]['n']) for s in (T,E))))
    return '\n\n'.join([table(['Nhãn', 'Train* count (%)','Test* count (%)'],rows),
        f'**VERIFIED cross-tab** Train* {many(p[T]["combos"])}. Test* {many(p[E]["combos"])}. '
        'Mỗi tỷ lệ ở bảng chia cho số dòng trong split. Nhãn được công bố theo connection UNSW; '
        'không có tệp event list/ground-truth nguồn để tái kiểm chính xác từng annotation. Independent capture groups UNKNOWN. '
        'Mâu thuẫn giữa `label` và taxonomy trong cùng dòng khác với mâu thuẫn giữa nhiều dòng có cùng vector (mục 11).',
        'Số attack theo dải ID export minh họa cấu trúc thứ tự. Dải `j` dùng row `index // 10.000` (index từ 1). ' +
        table(['Split','Dải','Normal','Attack'], [(s, k, x.get('0',0),x.get('1',0)) for s in (T,E) for k,x in p[s]['segments'].items()])])


def samples(d):
    lines = ['Mẫu từ record đã đọc. Chỉ giữ feature allowlist, nhóm log và nhãn public. Có một Normal và một Attack từ mỗi split, '
             'hai mẫu EVE flow, hai EVE alert, hai Wazuh Suricata và hai Wazuh SSH. `null` nghĩa đầu vào vắng, '
             'counter Wazuh dạng chuỗi được giữ kiểu gốc. Không in địa chỉ, port, ID, payload hoặc user.']
    for s in (T,E):
        lines.append(f'**{"Train*" if s == T else "Test*"}**')
        lines.append('```jsonl\n'+'\n'.join(json.dumps(v, ensure_ascii=False) for v in d['public'][s]['samples'].values())+'\n```')
    for key, vals in d['local']['samples'].items():
        lines.append(f'**{key}**')
        lines.append('```jsonl\n'+'\n'.join(json.dumps(v, ensure_ascii=False) for v in vals)+'\n```')
    return '\n\n'.join(lines)


def coverage(d):
    base = d['local']['coverage']
    cols = ('proto','flow.start','flow.end','flow.pkts_toserver','flow.pkts_toclient','flow.bytes_toserver',
            'flow.bytes_toclient','pkt4_typed','flow6_typed','all_ip_and_port')
    first = [(k, f(v['n']), *(count(v.get(t,0),v['n']) for t in cols)) for k,v in base.items()]
    extra = ('app_proto','flow.age','flow.state','tcp.tcp_flags','http.http_method','http.length','ftp.command','ttl','sttl','dttl','tcp.rtt')
    other = [(k, f(v['n']), *(count(v.get(t,0),v['n']) for t in extra)) for k,v in base.items() if k in
             ('flow','alert','http','fileinfo','wazuh/suricata','wazuh/sshd')]
    return '\n\n'.join([
        '**VERIFIED coverage raw.** So `có giá trị` theo path với N từng subtype. '
        'Cột `pkt4_typed` yêu cầu proto string, cặp timestamp có offset và `end≥start`, packet hai chiều int không âm. '
        'Cột `flow6_typed` thêm byte int không âm. Inference gate còn yêu cầu subtype `flow`; coverage schema chưa xác nhận parity producer.',
        table(['Subtype','N',*cols],first),
        table(['Subtype','N',*extra],other),
        'Các probe `tcp.src_win`, `tcp.dest_win` và `ftp.completion_code` không có giá trị ở raw. '
        'Cột `all_ip_and_port` là coverage đầu vào cho `is_sm_ips_ports`, biến excluded khỏi v0. '
        'Kiểu raw của Wazuh alert Suricata cho counter là: ' + many({k:v for k,v in base['wazuh/suricata'].items()
                        if k.startswith(('flow.pkts_','flow.bytes_')) and ':' in k}) + '. '
        'Trong Wazuh SSH: ' + many({k:v for k,v in base['wazuh/sshd'].items() if k.startswith('data.')}) + '. '
        'Route exact report: EVE flow có đủ schema v0 để replay, Wazuh alert không đủ schema flow. '
        'Khả năng log live hiện tại chưa được đo.'
    ])


def distribution_shift(d):
    sc = d['scopes']
    names = [T,E,T+'_y0',T+'_y1',E+'_y0',E+'_y1','local_all','local_R102','local_without_R102',
             'local_eligible','local_eligible_R102','local_eligible_without_R102']
    rows = []
    for key in names:
        x = sc[key]
        n = x['n']
        prot = x['protocol']
        qs = lambda k: ' / '.join(f(x['fields'][k]['quantiles'][i]) for i in (2,4))
        rows.append((key, f(n), *(count(prot.get(k,0), n) for k in ('tcp','udp','icmp')),
                     count(n-sum(prot.get(k,0) for k in ('tcp','udp','icmp')), n), count(x['zero_dst'],n),
                     count(x['fields']['dur']['flags'].get('zero',0),n), *(qs(k) for k in CORE[1:])))
    def tv(x,y):
        nx, ny = sum(x.values()), sum(y.values())
        return f'{sum(abs(x.get(k,0)/nx-y.get(k,0)/ny) for k in x.keys() | y.keys())/2:.4f}' if nx and ny else '—'
    summaries = []
    for a,b in [(T,E),(T,'local_all'),(T,'local_R102'),(T,'local_without_R102'),
                (E,'local_all'),(E,'local_without_R102'),('local_R102','local_without_R102'),
                (T,'local_eligible'),(T,'local_eligible_without_R102'),('local_all','local_eligible')]:
        xa, xb = sc[a], sc[b]
        summaries.append((a,b,tv(xa['protocol'],xb['protocol']),*(tv(xa['hist'][k],xb['hist'][k]) for k in CORE[1:])))
    local = d['local']
    time_stats = local['outcomes']
    outcome_keys = ('before','episode','tail','after_collect','post_end_unknown')
    by_run = []
    for key, x in local['runs'].items():
        v = time_stats[key]
        role = local['direction'][key]
        by_run.append((key, f(x['n']), *(f(v.get(k,0)) for k in outcome_keys), many(x['protocol']),
                       f(x['fields']['dur']['quantiles'][2]), f(x['fields']['dur']['quantiles'][4]),
                       f(x['zero_dst']), *(f(role.get(k,0)) for k in ('attacker_to_target','target_to_attacker','other_or_missing'))))
    r, full = sc['local_R102']['n'], sc['local_all']['n']
    eligible, eligible_r = sc['local_eligible']['n'], sc['local_eligible_R102']['n']
    totals = sum((Counter(v) for v in time_stats.values()),Counter())
    return '\n\n'.join([
        '**VERIFIED/ESTIMATED** So descriptive distributions, không dùng giá trị public để fit vào local. '
        'Các phép chiếu thống kê ghép nominal field meanings, chưa xác nhận parity producer. `declared_test` = Train*, '
        '`declared_train` = Test*, hậu tố `_y0`/`_y1` chỉ public. Local all gồm flow typed; eligible dùng `[start,collect_end)` theo timestamp emit '
        'chỉ với manifest có mốc đầy đủ (R105 loại khỏi eligible). Mỗi số protocol, zero ghi exact. P50/p95 lấy reservoir, hệ thời gian giây.',
        table(['Scope','N','TCP','UDP','ICMP','Proto khác','dpkts=0','dur=0','dur p50/p95','spkts p50/p95','dpkts p50/p95',
               'sbytes p50/p95','dbytes p50/p95'],rows),
        '**Khoảng cách TV** `0.5 × Σ|p−q|` (0 giống nhau, 1 không giao). Dùng histogram exact với các bin chung `≤bound`/overflow; '
        'proto dùng enum lowercase đầy đủ. Giá trị này đo shift marginal, chưa đo shift có điều kiện theo lớp. '
        'Biên duration (s): ' + ', '.join(map(str,d['bins']['dur'])) + '; packet: ' + ', '.join(map(str,d['bins']['pkts'])) +
        '; byte: ' + ', '.join(map(str,d['bins']['bytes'])) + '.',
        table(['Scope A','Scope B','Proto TV','Dur TV','Spkts TV','Dpkts TV','Sbytes TV','Dbytes TV'],summaries),
        f'**R102.** {f(r)}/{f(full)} ({pc(r,full)}) typed flow raw; trong cửa sổ đủ mốc còn '
        f'{f(eligible_r)}/{f(eligible)} ({pc(eligible_r,eligible)}). '
        'Bảng theo run tách cả ngoài cửa sổ. `attacker→target`/`target→attacker` '
        'là cặp role theo manifest, chưa là nhãn event và chưa xác nhận hướng flow khớp exporter khác. '
        f'`flow.age=0` dù `end−start>0` ở {f(totals["age_zero_duration_nonzero"])} flow raw, '
        f'độ lệch tuyệt đối ≥1 s ở {f(totals["age_duration_diff_ge1"])}. Dùng timestamp delta thay age.',
        table(['Run','Flows','Before','Episode','Tail','After collect','Post-end unknown','Proto','Dur p50','Dur p95','Dpkts=0',
               'Attacker→target','Target→attacker','Khác/thiếu'],by_run),
        '**INFERRED** R102 vừa làm lệch tỷ trọng giao thức vừa làm lệch duration/counters; '
        'báo cả all, eligible và không R102 khi đánh giá pipeline. Chênh lệch còn phản ánh generator, lab, flow timeouts, hướng và byte accounting. '
        'Không suy ra model calibration, class prior hoặc FPR local khi không có nhãn flow local.'
    ])


def split(d, extra):
    profiles = dict(d['profiles']) | extra['profiles']
    ntr, nte = d['public'][T]['n'], d['public'][E]['n']
    rows, conflicts = [], []
    def g(x,k): return f(x.get(k,0))
    for key, p in profiles.items():
        x = p['metrics']
        rows.append((key, len(p['columns']),g(x,'train_distinct'),g(x,'test_distinct'),g(x,'train_duplicate_excess'),g(x,'test_duplicate_excess'),
                     g(x,'shared_keys'),count(x.get('train_rows_shared',0),ntr),count(x.get('test_rows_shared',0),nte)))
        conflicts.append((key,*(g(x,k) for k in ('train_binary_conflict_groups','train_binary_conflict_rows',
                         'test_binary_conflict_groups','test_binary_conflict_rows','all_binary_conflict_groups',
                         'shared_with_different_binary_possible','shared_binary_disjoint','train_category_conflict_groups',
                         'test_category_conflict_groups','all_category_conflict_groups','shared_with_different_category_possible',
                         'shared_category_disjoint'))))
    result = ['**VERIFIED overlap.** `raw_all` hash cell CSV nguyên văn có ID và 2 target; `raw_without_id` bỏ ID, giữ target; '
              '`typed42_X` bỏ ID và cả hai target, parse int/float64, sạch khoảng trắng và lowercase enum. '
              '`flow6_X` sử dụng `proto,dur,spkts,dpkts,sbytes,dbytes`; `pkt4_X` bỏ hai cột byte. `proto_X` là baseline chỉ giao thức. '
              '`model_*` map proto về TCP/UDP/ICMP/OTHER và cast `log1p` của numeric không âm sang float32 trước scaler; '
              'sau khi fit cần chạy lại check trên feature chính xác đã serialize. '
              'BLAKE2b-128 với domain cố định từng projection; exact profile có xác suất digest collision không đáng kể. '
              'Số bản lặp dư là `N−distinct`; “shared” tính số dòng có key xuất hiện ở cả hai tệp, dùng N split làm mẫu số.',
              table(['Projection','D','Unique Train*','Unique Test*','Dòng lặp dư Train*','Dòng lặp dư Test*','Key chung',
                     'Dòng Train* shared','Dòng Test* shared'],rows),
              'Một key conflict có nhiều nhãn trong một tập hoặc hợp hai tập. Số dòng conflict tính tất cả dòng thuộc key. '
              '“Shared any” cho biết có cặp có nhãn khác nhau giữa hai split, có thể đồng thời có nhãn giống nhau; '
              '“Disjoint” nghĩa hai tập nhãn của key không giao. `raw_all`/`raw_without_id` chứa target nên conflict=0 theo thiết kế.',
              table(['Projection','Train binary key','Train binary row','Test binary key','Test binary row','Binary any global',
                     'Binary shared any','Binary shared disjoint','Train cat key','Test cat key','Cat any global','Cat shared any',
                     'Cat shared disjoint'],conflicts)]
    witness_rows = []
    test_rows = []
    for mode in ('typed42_X','flow6_X','pkt4_X','model_pkt4_X','model_flow6_X'):
        it = profiles[mode]
        w = it['witness']
        for split_key, values in it['witness_cat'].items():
            witness_rows.append((mode, split_key, f(w[split_key+'_groups']), f(w[split_key+'_rows']),
                                 f(values.get('Normal',0)), f(sum(values.values())-values.get('Normal',0)), many(values)))
        for key, values in it.get('test_slices',{}).items():
            test_rows.append((mode,key, f(sum(values.values())), f(values.get('Normal',0)),
                              f(sum(values.values())-values.get('Normal',0)),many(values)))
    result.extend([
        '**Dry run tách theo feature key**. Khóa Test*. Bỏ key X trùng Test* khỏi nguồn Train*, '
        'quarantine key có nhãn nhị phân mâu thuẫn trong Train*, hash group seed 6179 chia khoảng 85/15. '
        'Đếm giữ nguyên multiplicity để audit support. Các tập loại ra chỉ hiển thị số lượng; no fit. '
        'Không coi việc key giống nhau là chứng cứ cùng gói tin hoặc cùng capture.',
        table(['Projection','Partition','Groups','Rows','Normal','Attack','Category counts'],witness_rows),
        table(['Projection','Locked Test* slice','Rows','Normal','Attack','Category counts'],test_rows)])
    return '\n\n'.join(result)


def memory(d,extra):
    n = d['public'][T]['n']
    field = d['public'][T]['fields']
    d_full = 39 + sum(len(field[k]['categories']) for k in ('proto','service','state'))
    rows = []
    for label, dim, nn in [('pkt4, 4 proto + 3 numeric',7,n),('flow6, 4 proto + 5 numeric',9,n),
                            ('full, 39 numeric + vocab 3 enum',d_full,n),('SGD batch tối đa',9,10_000),
                            ('inference batch tối đa',9,512)]:
        size = nn*dim*4
        rows.append((label,f(nn),dim,'float32',f(size),f'{size/1024**2:.2f}'))
    return '\n\n'.join([
        f'**VERIFIED audit RSS** {f(d["peak_rss_kib"])} KiB ({d["peak_rss_kib"]/1024:.1f} MiB) trong {d["elapsed"]:.1f} s. '
        f'Pass projection model {f(extra["peak_rss_kib"])} KiB ({extra["peak_rss_kib"]/1024:.1f} MiB) trong {extra["elapsed"]:.1f} s.',
        '**ESTIMATED** dense float32 theo `N×D×4`, upper bound trước split/dedup. Full OHE dùng cardinality enum Train* '
        'chưa giảm rare bucket, giả định không thêm missing indicators. Solver có thể tạo copy và dùng float64, dự toán 2–4 lần matrix cộng runtime.',
        table(['Population','N','D','Dtype','Bytes','MiB matrix'],rows),
        f'Linear binary D=7..{d_full} có `(D+1)×8` byte cho hệ số float64 '
        f'(~64–{(d_full+1)*8:,} B). Scaler cần cỡ 16×D byte cho mean/scale. '
        'JSON/metadata/vocab/model bên ngoài có thể nâng artifact lên khoảng 5–100 KiB (ESTIMATED). '
        'Cây depth 4–6 có tối đa 31–127 node; nếu 64 B/node thì riêng node khoảng 2–8 KiB. '
        'Artifact thực tế cần đo sau fit và serialize, nhất là full vocab và thư viện.'
    ])


def summary(d,extra):
    p = d['public']
    m = extra['profiles']
    sc = d['scopes']
    px = m['typed42_X']['metrics']
    pr = m['model_pkt4_X']['metrics']
    r, n = sc['local_R102']['n'],sc['local_all']['n']
    return '\n'.join([
        f'1. **VERIFIED** `{SMALL}` có {f(p[E]["n"])} dòng, `{LARGE}` có {f(p[T]["n"])}. '
        'Quy ước công bố UNSW có kích thước theo chiều ngược lại, nên vai trò chỉ suy ra theo kích thước cho đến khi xác minh provenance.',
        f'2. **VERIFIED** Train* có {f(p[T]["labels"]["0"])} Normal và {f(p[T]["labels"]["1"])} Attack. '
        f'Test* có {f(p[E]["labels"]["0"])} Normal và {f(p[E]["labels"]["1"])} Attack. Có đủ 9 attack category, nhưng Worms hiếm.',
        f'3. **VERIFIED** Có {count(px["test_rows_shared"],p[E]["n"])} dòng Test* trùng X42 với Train*, '
        f'và {count(pr["test_rows_shared"],p[E]["n"])} trùng theo phép chiếu model `pkt4`. Có key cùng feature nhưng khác nhãn, được lượng hóa ở mục 11.',
        f'4. **VERIFIED** {f(n)}/{f(n)} EVE flow có đủ input typed cho phép chiếu 6 field. '
        'Wazuh alert thiếu đầu vào flow hoàn tất. Parity duration, hướng, byte accounting và schema live chưa xác minh.',
        f'5. **VERIFIED** R102 đóng góp {f(r)}/{f(n)} ({pc(r,n)}) flow raw. '
        'Các bảng shift tách all, R102, ngoài R102 và cửa sổ collect. Chưa có benign/attack đáng tin ở cấp flow local để đánh giá detector.'
    ])


def repro(d):
    return '''Lệnh chạy từ thư mục gốc repo. JSON tổng hợp lưu tại `/tmp`. Các tệp công khai và log gốc chỉ đọc. SHA-256 của báo cáo trước, kiểm lại trước/sau, là `986320bc7b5f89078ec9b96d01dcfeb6282a32e722770c3c0d61c353adcac259`.

```bash
sha256sum DATASET_AUDIT_SIEM.md ../datasets/public/UNSW/*
free -b
df -B1 . /tmp
/usr/bin/time -v python3 -B audit_tools/unsw_audit.py ../datasets > /tmp/unsw_nb15_audit.json
/usr/bin/time -v python3 -B audit_tools/unsw_audit.py ../datasets --extra-projections > /tmp/unsw_nb15_extra.json
python3 -B audit_tools/unsw_report_tables.py /tmp/unsw_nb15_audit.json /tmp/unsw_nb15_extra.json > /tmp/unsw_nb15_sections.md
```

Main đọc 257.673 dòng public mỗi pass, 49 mục từ metadata, 20 `run.json`, 126.678 EVE raw và 934 alert Wazuh raw. Metadata 49 mục nhỏ nên đọc toàn bộ. `dataset_audit.py` cung cấp JSONL parser có cap line và các helper time/hash. Public dùng strict CSV UTF-8 BOM, profile/IQR bằng hai pass đọc từng dòng. Một digest map bounded cho mỗi projection. Pass extra chạy model projection và đếm Test* slice; không train model. Seed reservoir/group 6179. Numeric đã parse strict, profile typed dùng float64, model projection dùng float32. Quantile lấy order statistic reservoir, không nội suy. Tệp raw không xuất lại, snapshots không được đọc bởi script bổ sung. Các bước training/replay production ở mục 14–15 là đề xuất.'''


def handoff(d, extra):
    p, sc = d['public'],d['scopes']
    cfg = {
        'dataset_paths': [f'../datasets/public/UNSW/{LARGE}', f'../datasets/public/UNSW/{SMALL}',
                          '../datasets/public/UNSW/NUSW-NB15_features.csv', '../datasets/raw/<run>/{eve.json,alerts.json,run.json,ground_truth.csv}'],
        'record_counts': {'Train*_inferred':p[T]['n'],'Test*_inferred':p[E]['n'], 'local_raw_flow':sc['local_all']['n'],
                          'local_R102_flow':sc['local_R102']['n'],'local_raw_wazuh':934,'local_episode':20},
        'sample_unit': {'public':'exported bidirectional flow/connection', 'local':'emitted EVE flow; Wazuh is alert'},
        'label_column': {'public':['label','attack_cat'], 'local_flow':'UNKNOWN'},
        'label_values': {'public_binary':p[T]['labels'], 'attack_cat':list(p[T]['categories']), 'local_event_benign_verified':0},
        'label_provenance': 'UNSW cyber range public CSV; source GT and exporter config absent. Local GT episode only.',
        'independent_group_count': {'public_capture':'UNKNOWN','local_run_manifests':20,'local_run_days':1},
        'split_keys': 'Freeze checksum & validate swapped filename roles, group X (capture absent), lock Test*, seen/unseen slices; future local capture/site/day/incident.',
        'usable_features': {'v0_schema_replay':list(CORE[:4]), 'v1_only_after_byte_parity':list(CORE[4:])},
        'incompatible_features': ['Wazuh alert counters as completed flow','service/app_proto direct copy','state mapping','ct history','TTL/packet timing/handshake','targets and IDs'],
        'inference_source': 'direct emitted EVE flow or verified lossless mirror; Wazuh alert only for separate triage',
        'feature_coverage': {'raw_flow6': [d['local']['coverage']['flow']['flow6_typed'],sc['local_all']['n']],
                             'Wazuh_flow6': [0,934], 'live':'UNKNOWN'},
        'available_ram': {'audit_initial_bytes':3418517504,'inference_host':'UNKNOWN'},
        'recommended_task':'Offline UNSW binary benchmark; local coverage/parity replay until new flow ground truth',
        'recommended_model_candidates':['Majority + protocol-only baseline','L2 Logistic Regression','SGDClassifier log_loss','small tree ablation'],
        'fallback':'Schema/replay sidecar and Wazuh severity/rule baseline, without a deployed UNSW score',
        'verdict':{'offline':'CONDITIONAL GO','production_UNSW':'NO-GO','instrumented_replay':'GO'},
        'blockers':['upstream checksum/provenance of swapped roles','feature/flow-boundary parity','local labeled benign and attack','live EVE/Wazuh export and independent replay'],
        'overlap_test_rows': {m:extra['profiles'][m]['metrics']['test_rows_shared'] for m in extra['profiles']},
    }
    return '```json\n'+json.dumps(cfg,ensure_ascii=False,indent=2)+'\n```'


def main():
    d, x = [json.loads(Path(path).read_bytes()) for path in sys.argv[1:3]]
    out = {'SUMMARY':summary(d,x), 'INVENTORY':inventory(d), 'SCHEMA':schema(d), 'QUALITY':quality(d), 'LABELS':labels(d),
           'SAMPLES':samples(d), 'COVERAGE':coverage(d), 'SHIFT':distribution_shift(d), 'SPLIT':split(d,x), 'MEMORY':memory(d,x),
           'REPRO':repro(d), 'HANDOFF':handoff(d,x)}
    for key, value in out.items():
        print(f'<!-- {key} -->\n{value}\n<!-- /{key} -->\n')


if __name__ == '__main__':
    main()

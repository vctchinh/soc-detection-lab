# Base AI V2 — Scaffold report

Ngày 09/12/2026. **Scaffold hoàn thành; audit dữ liệu thật và parity Ubuntu còn BLOCKED.
NOT READY for training. Chưa train.**
Không fit estimator/encoder/calibrator, không scoring raw, không tạo traffic, tải dataset,
thay đổi Wazuh/Suricata, commit hoặc push. Không tạo model/artifact thực.
Áp dụng skill repo `.agents/skills/siem-alert-trainning/SKILL.md` cho execution gates,
giới hạn tài nguyên và evidence semantics; mục tiêu unsupervised V2 theo yêu cầu hiện tại.

## File và tái sử dụng

| File mới | Vai trò |
|---|---|
| `ml/reports/BASE_AI_V2_DATASET_AUDIT.md` | Audit nguồn, mapping, dữ liệu thiếu, chiến lược và gate NOT READY |
| `ml/src/siem_ml_v2/__init__.py` | Package/version riêng, import không thực thi pipeline |
| `load.py` | Streaming local JSONL → adapter V1; đếm ok/reject và từng lý do, missing file, blank; giữ run rỗng, chặn dòng >4 MiB |
| `features_v2.py` | Tái dùng `History` + `features.extract` V1; allowlist loại rule ID/SID; thêm context và lịch sử V2; tách keys/features |
| `splitting.py` | Đề xuất split 60/20/20 theo group đã có clocks; kiểm temporal không chồng, đủ train/validation/test; không chia từng alert |
| `train.py` | Fit train-only, FrequencyBaseline và IsolationForest; CLI gated; kiểm prepared hash/split/dedup/order/caps; output mới độc quyền |
| `score.py` | Raw IF anomaly và scale percentile 1–99 chỉ học trên validation sau execution gate; clip 0–100 |
| `aggregate.py` | Episode theo run scope + observer/src/family/availability window; max anomaly, max severity; giữ member IDs, không sửa alert gốc |
| `priority.py` | Severity floor, công thức weighted có max bảo vệ severity; cold/maturity route; hard-severity queue |
| `evaluate.py` | Recall@K, Alert Reduction Rate, so Model 0/1/2 cùng episode population; thiếu alert GT/TN ghi N/A |
| `ml/tests_v2/{__init__,test_scaffold}.py` | 17 unittest không-fit, fixture tổng hợp chỉ phục vụ kiểm logic |

Không sửa `ml/src/siem_ml/` hoặc `ml/configs/`. Không thêm cấu hình V2 vào config V1.
`.gitignore` đã thay đổi từ yêu cầu trước để ignore `/YeuCau/`; không phải thay đổi V1.

## Contract và lựa chọn triển khai

- Local clock = `available_at` manager timestamp; UTC hour 0–23 là category (không raw timestamp).
  Replay giữ thứ tự arrival, timestamp bằng nhau thấy các dòng trước; late event không đọc
  long-history tương lai và không insert vào cả state V1/V2. Extractor khóa một run,
  `replay` tạo state mới mỗi run và từ chối run interleaved. Cùng hàm dùng cho inference sau này.
- V1 60/300s giữ nguyên semantics, family lịch sử V1 là http/dns/source, khác family V2
  auth/sudo/pam/ssh/protocol dùng cho long history và aggregation; không thay registry V1.
- Long history 24h, tối đa 128 entity và 2.048 event/entity. `historical_frequency` là
  **count** family trong lịch sử còn giữ; `first_seen` nghĩa là chưa thấy trong cửa sổ/state
  còn giữ, không phải lần đầu suốt đời. TTL/cap/eviction có counters; cap đánh mất maturity
  tới khi entity reset/TTL. Không trình bày count sau cap là exact full-day count.
- `behavior_deviation` = độ lệch tuyệt đối của count trong bin 300s vừa hoàn thành so với
  mean/std các bin hoàn thành trước đó, bỏ bin đầu chưa đủ và bin hiện tại; mẫu số std+1.
  Bao gồm zero bins trong phạm vi đã bắt đầu quan sát. Ít nhất 12 reference bins và không cap
  mới mature; con số này là **mặc định scaffold chưa validation**, không phải gate đã đạt.
  Có gap thu thập sẽ làm zero bins không đáng tin: cần capture coverage review trước fit.
  Chưa mature trả -1; observer missing không mature. Per-entity không dùng một IF/host.
- Auth chỉ map exact groups authentication_success/failed/failures; conflict → invalid,
  chưa map → missing. Failed count causal 300s theo observer/source/src/user, thiếu cả src/user
  trả -1; auth missing/invalid/not_applicable cũng trả -1 (vá trong phiên hoàn thiện).
  Rule 5402 chỉ derive sudo/privileged flag theo ví dụ đặc tả, không suy ra login success.
  Không parse raw command/text. Mapping/ruleset thực vẫn cần kiểm trước training.
- ICMP type/code thiếu → missing; sai kiểu/phạm vi → invalid; ngoài ICMP → not_applicable.
  Sentinel V1 tái dùng nguyên trạng (một số invalid context V1 gộp missing/other);
  không tuyên bố đã sửa V1 để tách invalid toàn bộ. OOV là category không gặp train:
  DictVectorizer train-only bỏ category đó thành zero block, không học lại trên val/test.
- Ma trận chỉ nhận allowlist `COLUMNS`; khóa IP/host/user/rule ID/run/time/labels bị loại.
  Numeric -1 giữ nguyên, số không âm log1p. Không fit transform ở extractor.
  DictVectorizer sparse float32 fit train, IF seed 1729, 200 trees, max_samples≤256,
  contamination=.05 và n_jobs=1; tham số scaffold chưa chứng minh chất lượng.
- FrequencyBaseline đếm train-only theo observer/source/family; điểm rarity =
  100*(1-count_family/total_entity); entity chưa thấy → None/insufficient_evidence.
  IF raw = -score_samples; scale low/high học validation. Scale suy biến fail closed.
- Priority = max(severity_norm, .7*severity_norm+.3*anomaly, hard_floor).
  Với anomaly cố định, priority monotonic theo severity và luôn ≥ severity ban đầu.
  Level≥12 có floor≥75 và `must_review=True`; rank_key đặt nhóm này trước nhóm thấp.
  Cold/immature/thiếu score → insufficient_evidence, giữ severity, vẫn phải review;
  hard floor không bị route cold ghi đè. Các level thấp có thể đổi thứ tự do anomaly
  theo mục tiêu ranking. Weight .7/.3 và ngưỡng review 50 chưa được chọn trên validation.
- Episode dùng fixed window availability 300s, không tuyên bố là incident GT hoàn chỉnh;
  episode lạnh nếu bất cứ member cold/immature (chính sách bảo thủ). GT cần mapping tới
  episode_id này; Recall@K có denominator cả positive GT không phát sinh alert.
  Không có GT/không có positive → N/A. Precision/Recall/FPR cấp alert luôn N/A trong API này
  vì chưa nhận GT alert độc lập. ARR tách aggregation-only và review workload;
  Model 0 giữ review mọi episode, Model 1/2 áp cùng guardrail. ARR không phải giảm false positive.

## Kiểm chứng thực hiện

Từ root repo, PowerShell:

```powershell
$env:PYTHONPATH='ml/src'
$env:OPENBLAS_NUM_THREADS='1'
$env:OMP_NUM_THREADS='1'
$env:MKL_NUM_THREADS='1'
python -B -m unittest discover -s ml/tests_v2 -v
git diff --exit-code -- ml/src/siem_ml ml/configs
git diff --check
```

VERIFIED: **17/17 pass**, exit 0; lần cuối sau thay đổi code chạy 4.605s theo unittest.
Kiểm frozen directories exit 0, không có diff; whitespace check exit 0.
Tests bao phủ malformed/unsupported/clock/UTF8/oversize load, empty run/missing root,
causal prefix, tie, late, reset/caps, deviation completed bins, auth/ICMP,
severity monotonic/floor/cold/queue, temporal group split, dedup cross-split,
determinism, feature allowlist, normalization fixture và metrics N/A/Model 0/1/2.
Tripwire mock chặn estimator/encoder fit; cờ mặc định chặn frequency fit và percentile fit.
Subprocess CLI không cờ trả exit **2 có chủ đích**, báo training blocked trước mọi fit/scoring.
Các fixture không phải alert dataset hoặc bằng chứng hiệu quả model.

VERIFIED runtime kiểm thử: Windows, Python **3.11.6**, numpy 2.4.4, scipy 1.17.1,
scikit-learn 1.8.0, joblib 1.5.3, threadpoolctl 3.6.0. Khác runtime V1 kỳ vọng
Python 3.12.3 và versions tại `ml/requirements.txt`; chưa kiểm runtime Linux pinned,
không cài/upgrade gì trong lần này. HEAD `0c399ff900ef9de7d85a38692fc66400478f2dd0`.
Ổ D trống khoảng 110.87 GB lúc kiểm; máy kiểm thử có RAM tổng 16,392,916 KiB,
free 1,047,248 KiB lúc probe. Đây không phải máy đích 4 vCPU/~5.7 GiB.
Không đo peak RSS/CPU fit, throughput hay chất lượng anomaly. Không chạy suite V1 có thể
chứa fitting; chỉ đọc lại V1 và kiểm không có thay đổi.

## Blocker và lệnh fit sau phê duyệt

**Không chạy các lệnh fit dưới đây bây giờ.** Audit NOT READY; không có raw tại
`../datasets/raw`/`datasets/raw` hoặc AIT ở root mong đợi, không thể replay raw thật.
Chưa có prepared rows, frozen manifest/split/near-template audit, routine review,
GT linkage hoặc validation-selected policy. Không tạo file giả đánh dấu gate đã qua.

Sau khi bổ sung dữ liệu và có phê duyệt riêng, tạo derived JSONL tại
`ml/artifacts/v2/prepared/rows.jsonl`, mỗi dòng là output extractor
`{"keys": {...}, "features": {...}, "split": "train|validation|test"}`.
Tạo state theo run trước sampling; không trộn family ngoài scope hay label vào feature.
Giữ test distribution; CLI đọc keys/split test để kiểm isolation, không transform/score test.
CLI bounded ≤100.000 canonical keys tổng, ≤64.000 train+validation, mỗi split fit/calibration
≤32.000 rows. Đây là trần scaffold: vượt trần phải thiết kế batch/manifest mới, không
tự cắt validation/test hay ghi đè dữ liệu nguồn. Review near-template độc lập trước freeze.

Plan `ml/artifacts/v2/prepared/readiness.json` bắt buộc có:

- `rows_sha256`: SHA-256 bytes prepared JSONL; `split`: map run/group ID → split.
- `group_intervals`: map cùng ID → `[first_available_at,last_available_at]`, số epoch UTC.
  Ba split phải có support, temporal không chồng; run_id ở đây phải đại diện group độc lập,
  gộp run/session phụ thuộc trước, không dùng tên file để suy luận độc lập.
- Các boolean chỉ ghi true khi có evidence: `routine_reviewed`, `episode_gt_linked`,
  `dedup_audited`, `near_template_audited`, `split_frozen`, `test_frozen`,
  `feature_contract_reviewed`, `resource_plan_reviewed`.
- `approval_reference`: tham chiếu phê duyệt thật. Bổ sung đường dẫn/hash evidence,
  cohort policy và giới hạn dữ liệu vào plan; boolean không thay thế review của owner.

Lệnh chính xác từ root repo trên Linux runtime đã chuẩn bị, **chỉ sau phê duyệt**:

```bash
export PYTHONPATH=ml/src
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python -B -m siem_ml_v2.train \
  --rows ml/artifacts/v2/prepared/rows.jsonl \
  --plan ml/artifacts/v2/prepared/readiness.json \
  --out ml/artifacts/v2/v2-iforest-001 \
  --execute-training
```

Chọn output mới chưa tồn tại; nếu tồn tại CLI từ chối. Sau duyệt, lệnh này fit preprocessing/IF
và thống kê frequency **chỉ train**, học percentile từ validation; lưu model.joblib,
manifest/hash/runtime/contract/plan, split_v2.csv và model_card.md trong output mới.
Không promote/deploy/chấm test. Nếu lỗi sau tạo directory, giữ lại để audit và dùng ID mới.
Weight/review threshold và episode-GT comparison cần bước validation freeze riêng sau fit;
scaffold chưa phải pipeline release production, chưa có trusted artifact loader hoặc
live queue/checkpoint. Plan hiện chưa tồn tại nên lệnh là hướng dẫn thực thi có điều kiện,
không tuyên bố có thể train ngay. Cần đo RAM/swap trên máy đích, kiểm pinned runtime
và dừng khi vượt ngân sách; threadpool_limits=1 trong fit, n_jobs=1, không chạy song song.

**Dừng tại audit + scaffold + test; chờ phê duyệt training.**

## Phiên hoàn thiện AI: audit script + robustness (09/12/2026)

Phạm vi chỉ phần AI; không dựng hay kết nối SIEM. **Chưa hoàn thành audit dữ liệu thật hoặc
runtime parity đích**: công cụ vẫn ở checkout Windows; `.venv/bin/python` không tồn tại;
không truy cập được `/home/vanh/SIEM/soc-detection-lab`. WSL Ubuntu không có path này,
SSH alias ubuntu-vm bị từ chối kết nối. Không cài/nâng cấp package, không chuyển file vào
máy khác, không tải dữ liệu hay chỉnh `.gitignore` trong phiên này.

### Kết quả runtime thực đo

| Hạng mục | VERIFIED tại môi trường hiện tại | Trên Ubuntu đích |
|---|---|---|
| OS / Python | Windows / 3.11.6 | UNKNOWN; chưa chạy 3.12.3 |
| numpy / scipy | 2.4.4 / 1.17.1 | UNKNOWN |
| scikit-learn / joblib / threadpoolctl | 1.8.0 / 1.5.3 / 3.6.0 | UNKNOWN |
| `python -B -m unittest discover -s ml/tests_v2 -v` | **25 pass, 0 fail**, exit 0; lần kiểm cuối có đầy đủ thay đổi chức năng: 5.058s | Chưa chạy |
| `python -m pip check` | `No broken requirements found.`, exit 0 | Chưa chạy |
| `python -B -m siem_ml_v2.audit` | exit 0; local/ait exists=false, metrics/files=null, NOT_READY | Chưa chạy |

Không gọi pip check sạch trên Windows là dependency parity Linux; phiên bản Windows
khác `ml/requirements.txt`. Cần thực hiện chính xác các lệnh sau trong repo Ubuntu khi
có quyền truy cập, không cần triển khai SIEM:

```bash
export PYTHONPATH=ml/src
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python -V
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest discover -s ml/tests_v2 -v
.venv/bin/python -B -m siem_ml_v2.audit
```

Audit JSON stdout đã kèm versions; không ghi đè evidence hay tạo artifact. Đường dẫn
dataset thiếu trả UNKNOWN với metrics=null, không giả định corpus rỗng. Report dataset
đã cập nhật evidence thiếu root trong phiên này và protocol đo; số 934/955 vẫn chỉ là
evidence lịch sử/tài liệu, chưa biến thành VERIFIED của lần chạy mới.

### Vá và test mới

- `priority.py`: level None/int âm → `unmapped_event`, priority/severity=None,
  must_review=True; không tạo severity âm/giả định 0. Level sai kiểu hoặc >16 vẫn reject.
  `rank_key` xử lý thiếu level/score; hàng level≥12 vẫn đứng trước, unmapped giữ review
  và đứng trước nhóm level thấp. Công thức/floor/cold của các level hợp lệ giữ nguyên.
- `evaluate.py`: cả Model 0/1/2 gọi nhánh unmapped khi level thiếu/âm;
  không nhân severity âm; output thêm routes để kiểm review workload không bỏ unmapped.
- `aggregate.py`: member thiếu level không làm crash; episode không có level hợp lệ giữ -1;
  thiếu/None cold hoặc maturity dùng hành vi bảo thủ, không mặc định mature.
- `features_v2.py`: outcome auth missing/invalid không được coi như biết failed count=0;
  trả -1 nếu chưa map chắc chắn. Không sửa parser V1.
- `train.py` chỉ vá validate input: numeric âm chỉ chấp nhận sentinel -1, không đổi -0.5
  âm thầm thành missing. Không thực thi fit/encoder/calibration hoặc tạo model.
- `audit.py` mới: streaming load/replay, entity/bin/coverage, dedup/template proxy,
  hash local/SHA256SUMS, GT assertions và exact-ID inventory; AIT pinned-file hash inventory.
  Không import train/score, không gọi aggregator scoring hay tạo model.
- `test_audit.py` mới có 4 tests: absent roots, fixture read-only/replay counts,
  hash match/mismatch/traversal và AIT fixture inventory. Thêm 4 test case ở
  `test_scaffold.py` cho missing severity, missing aggregate context/maturity,
  input numeric/contract và auth unknown. Test cũ severity -1 được cập nhật theo contract
  mới: assertion route/None/review thay assertion raise; các kiểm severity hợp lệ vẫn giữ.
  Fixture nhỏ không phải dữ liệu training hoặc metric chất lượng model.

### Readiness và đặc tả ngoài Git

**NOT READY**: chưa đo dataset thật, chưa có routine cohort/GT linkage đã review,
frozen split/near-template audit, parity Python 3.12.3 hoặc phê duyệt training.
Không có boolean gate nào được chuyển true từ kết quả fixture. Lệnh fit sau phê duyệt
ở phần trên giữ nguyên, không chạy trong nhiệm vụ này.

VERIFIED: `git check-ignore YeuCau/He_Thong_Train_AI_V2_Chi_Tiet.md` xác nhận đặc tả
bị ignore bởi `/YeuCau/`. Đề xuất giữ quy tắc hiện tại theo yêu cầu trước của bạn;
nếu cần chia sẻ/version đặc tả cùng nhóm, nên cân nhắc bỏ ignore sau khi rà nội dung
riêng tư. Quyết định giữ hay bỏ thuộc về bạn; **phiên này không xóa/sửa dòng ignore,
không stage/commit/push**.

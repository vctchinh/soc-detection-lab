# Base AI V2 — Dataset Audit & Feasibility

Ngày 09/12/2026. **NOT READY for training.** Audit tài liệu và source, không fit/scoring,
không tải dataset, không truy cập SIEM. VERIFIED dưới đây nghĩa là kiểm được trong checkout;
số liệu trong báo cáo cũ được ghi rõ là evidence lịch sử, không phải đo lại raw.

## Evidence và phạm vi

### Kiểm lại trong phiên hoàn thiện (09/12/2026)

**VERIFIED:** công cụ vẫn chạy tại Windows checkout `D:/Hoc_Tap/2026-2027/KI_1/An_ninh_may_tinh/soc/soc-detection-lab`,
không phải `/home/vanh/SIEM/soc-detection-lab`. Không thấy `.venv/bin/python` và hai root dataset.
Probe WSL Ubuntu cũng báo đường dẫn `/home/vanh/SIEM/...` không tồn tại; SSH alias
`ubuntu-vm` báo connection refused. Không có phiên SSH vào máy đích.
Người dùng xác nhận chỉ hoàn thiện AI; không thực hiện công việc triển khai SIEM.

Đã chạy `python -B -m siem_ml_v2.audit` với 1 thread BLAS. Đây là script mới chỉ đọc,
tái dùng `load_local` và `features_v2.replay` (tạo Extractor riêng theo run).
Kết quả đo trong phiên này:

| Hạng mục | Evidence thực tế | Kết luận |
|---|---|---|
| `../datasets/raw` | resolved `D:/Hoc_Tap/2026-2027/KI_1/An_ninh_may_tinh/soc/datasets/raw`, exists=false | VERIFIED thiếu trong môi trường hiện tại; dữ liệu máy đích UNKNOWN |
| `../datasets/public/AIT-ADS` | resolved `D:/Hoc_Tap/2026-2027/KI_1/An_ninh_may_tinh/soc/datasets/public/AIT-ADS`, exists=false | VERIFIED thiếu trong môi trường hiện tại; dữ liệu máy đích UNKNOWN |
| Tổng local/source/reject/run/empty run | metrics=null, không phát sinh replay dataset | UNKNOWN, không ghi 0 alert |
| SHA-256/check SHA256SUMS | Không có raw để đọc | UNKNOWN |
| rule.level/rule_group_family | Không có raw để đọc | UNKNOWN |
| Entity/count/duration/bin 300s | Không có raw để đọc | UNKNOWN |
| Dedup/near-template | Không có raw để đọc | UNKNOWN |
| Coverage auth/ICMP/failed count/deviation/maturity | Không có raw để đọc | UNKNOWN |
| Routine cohort và episode GT linkage | Không có raw/GT để kiểm | BLOCKED, không suy benign từ run name |

Không thay UNKNOWN bằng số liệu của fixture hoặc số cũ 934/955. Chưa hoàn thành yêu cầu
audit **dữ liệu thật trên Ubuntu**, vì chưa truy cập được môi trường đó.

### Protocol script audit đã chuẩn bị

`ml/src/siem_ml_v2/audit.py` in JSON ra stdout, không ghi dữ liệu/report/artifact.
Không import module train/score, không fit/scoring/calibration, không mở kết nối SIEM.
Có cap 100.000 record nonblank (ok+reject); vượt cap báo lỗi, không trả mẫu giả làm toàn bộ.
Khi có raw, script đo:

- Load counts/source/reject reason/rule level/group; phân biệt file rỗng với run zero accepted.
- SHA-256 alerts.json mỗi run; đối chiếu mọi entry SHA256SUMS trong run, báo missing/mismatch/
  malformed/unsafe path, chỉ đọc các path resolved nằm trong run. Hash manifest không chứng minh nhãn đúng.
- Entity `(observer,source)` được pseudonym hóa; alert count, first/last availability, duration,
  số bin 300s có alert; có cả breakdown entity theo run vì history reset giữa run.
  Gộp thời lượng nhiều run không chứng minh coverage liên tục hoặc đủ maturity.
- Duplicate extra occurrences trong run và toàn corpus, không tự drop khi thống kê replay.
  Near-template là proxy equality trên source, severity/group và context protocol/port/app/HTTP/
  auth/ICMP/native family; bỏ identity/text/time/history. Báo số template, extra occurrences và
  số alert thuộc template lặp; **bao gồm exact duplicates**, không phải chứng minh cùng event.
- Bốn feature yêu cầu có count/% missing/not_applicable/invalid/present trên tổng accepted;
  baseline_mature count/% và min_reference_windows=12, không suy flag này thành baseline routine đạt gate.
- Inventory ground_truth.csv: row count/asserted kind, benign/routine **được khai báo**; verified benign
  vẫn UNKNOWN khi chưa review provenance. Exact episode_id match nếu CSV có cột này và trùng contract
  `(run,observer,src,family,floor(available_at/300))`; không có thì BLOCKED. Run/time overlap không
  tự coi là linkage. Match ID cũng chưa chứng minh semantics GT đúng.
- AIT chỉ kiểm existence và 25 file/hash đã pin trong registry bằng streaming 1 MiB/chunk;
  không replay AIT hay tuyên bố đã xác minh lại annotation alignment/routine.

Chạy trên máy chứa dữ liệu từ root repo (chưa chạy được tại máy đích trong phiên này):

```bash
export PYTHONPATH=ml/src
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python -B -m siem_ml_v2.audit
```

Kết quả JSON đầy đủ cần được dùng để cập nhật các ô UNKNOWN sau khi chạy trên raw thực;
không tự set gate true khi chỉ có thống kê hoặc khi test fixture pass.

- VERIFIED: branch `feature/ai-v1`; adapter/schema và History tại
  `ml/src/siem_ml/{alerts,features}.py`; registry tại `ml/configs/*.json`.
- VERIFIED: `../datasets/raw`, `datasets/raw`, `../datasets/public/AIT-ADS` không có trên máy
  thực hiện. Không có artifact V1 để kiểm lại. Raw coverage, hash hiện tại, thời lượng/entity,
  dedup và near-template V2: **UNKNOWN**. Không tạo manifest/split giả thay cho dữ liệu thiếu.
- Evidence lịch sử: `AIT_ADS_AUDIT.md` §3/§6/§14 và
  `ml/reports/AIT_BASE_AI_V1_PIPELINE_REPORT.md` ghi 934 alert/20 run,
  788 native + 146 EVE, một run alert rỗng; nguồn episode gồm scan, SSH brute-force,
  HTTP GET beacon và googleapis beacon. `DATASET_AUDIT_SIEM.md` ghi baseline benign chưa đủ,
  một ngày episode, vấn đề provenance R105 và clipping R102 cần rà.
- Đặc tả `YeuCau/He_Thong_Train_AI_V2_Chi_Tiet.md` §1 ghi BEN-01=1,
  BEN-NATIVE-01=9, BEN-EVE-WARM-01=11, tổng 955 không đếm lại Cold,
  và 791/955 unseen Interval. Đây là số được tài liệu cung cấp, **chưa xác minh lại**;
  không dùng 955 làm số input đo trong lần này. Thư mục YeuCau nằm ngoài Git.
- Evidence AIT: `AIT_ADS_AUDIT.md`, các báo cáo stabilization/retrain/reproducibility
  và `ml/README.md`: Zenodo 8263181 v1, CC BY 4.0; upstream commit
  `ce927ddaeaa674f6909e1de676fa7dc293e393bd`; config ghim hash 16 JSONL,
  labels.csv và 8 TXT. Báo cáo pipeline ghi native 1,986,905, EVE 306,635,
  fast 306,723, AMiner 55,558 trước canonical filtering. Không xác minh upstream/network
  hay hash raw trong audit này; đây là provenance lưu trong repo.

## Mapping và tính khả thi

| Nguồn/event | Mapping feature V2 | Baseline routine theo entity |
|---|---|---|
| Local native SSH/PAM | Context, 60/300s causal; auth success/failure từ nhóm rule đã map; failed count theo observer/source/src/user | UNKNOWN độ phủ routine; nhiều SSH fail do kịch bản không đại diện nhịp thường |
| Local sudo/session | Family sudo/PAM, privileged flag theo rule 5402 có ví dụ trong đặc tả; không dùng raw command | 9 fresh native không chứng minh baseline nhiều giờ/ngày hoặc user/host độc lập |
| Local EVE scan/ICMP | Protocol, port bucket, ICMP type/code nếu có, count/diversity/gap; ICMP không cần port | 1+11 fresh EVE ít và warm/cold không phải cohort độc lập |
| Local HTTP/googleapis beacon | App/HTTP context nếu trường tồn tại; frequency/deviation theo family, không dùng URL thô | Thiếu routine web/DNS và baseline theo vai trò host; alert-only selection bias |
| AIT native web/auth/audit | Cùng canonical schema qua domain AIT; derive history/frequency được về mặt cấu trúc | `-` và outside-window là unannotated, không phải benign; không mặc định dùng toàn bộ làm normal |
| AIT EVE TCP/UDP, HTTP/DNS | Context/history tương thích từng phần; clock replay giả định, vocabulary lệch local | Cần review cohort và domain riêng, không gộp entity local/AIT |
| Fast / AMiner / EVE non-alert | Adapter loại; không được biến thành alert giả | Không thuộc scaffold alert-only |

INFERRED: có thể tính frequency/first_seen/hour từ timestamp và entity, nhưng tính được
không chứng minh baseline đáng tin. Deviation cần các cửa sổ trước của chính entity, đủ cả
khoảng không có alert; không lấy mean/std toàn corpus hoặc tương lai. Alert-only không đo
được lưu lượng benign không sinh alert, không tuyên bố phát hiện bổ sung hay giảm false positive.
UNKNOWN: coverage auth parser, ICMP type/code, maturity, mất log và live clock parity.

## Dữ liệu thiếu theo event

| Event | Cần bổ sung trước gate |
|---|---|
| SSH/auth failure → success | Export routine đã được chủ hệ thống review gồm success, fail gõ sai và chuỗi liên quan; user/src keys hợp lệ, nhiều phiên/ngày; map groups/rules và xác minh parser; episode GT có linkage |
| PAM/sudo/privilege | Phiên admin hợp lệ, các nhịp sudo/session thường gặp theo host role; ruleset/version và bằng chứng mapping; episode cần xem độc lập với severity |
| Scan/network service | Routine connection/maintenance và discovery được review; nhiều capture/host; endpoint/protocol/port availability và timeline episode |
| ICMP | Routine health check theo host, giờ và type/code; phân biệt missing/invalid; nhiều ngày, không nhân bản warm/cold thành mẫu độc lập |
| HTTP/TLS/googleapis | Routine web/API/update và beacon episode có bằng chứng; context HTTP/TLS thiếu ghi missing; không coi tên miền là nhãn; nhiều phiên độc lập |
| DNS | Routine resolver/client theo entity và giờ, structured DNS coverage; episode GT nếu đưa vào đánh giá; hiện chưa chứng minh đủ support |
| Tất cả | Hash manifest, capture start/end/arrival clock, routine review provenance, dedup/near-template audit, temporal group split không chồng cửa sổ; cohort benign/routine validation/test và episode GT |

Không áp đặt số ngày/alert tùy ý làm tiêu chuẩn đã đạt. Owner phải chốt maturity,
minimum windows, review budget K và support theo group trước thu thập; mục tiêu ≥3 group
mỗi event/split là đề xuất của đặc tả, chưa được chứng minh trên dữ liệu hiện tại.

## Chiến lược

| Lựa chọn | Lý do/lợi ích | Hạn chế và điều kiện |
|---|---|---|
| Tái dùng local | Đúng domain; kiểm schema/history, regression và episode GT | Dùng diagnostic, chưa dùng toàn bộ làm normal; nhận raw/hash/run manifest và rà R102/R105 |
| Kết hợp AIT + local | AIT mở rộng context và case đánh giá | Tách domain/state; audit nguồn routine, không map unannotated thành benign; recheck clock, vocabulary và overlap; không tải lớn trong nhiệm vụ này |
| Thu thêm routine được phép | Cần thiết cho baseline entity, maturity và cold-start | Kế hoạch export thụ động do owner duyệt, có capture coverage và review provenance; không tạo traffic/đụng SIEM trong scaffold |
| Thu hẹp SSH/PAM + ICMP | Đã có ví dụ local, dễ kiểm mapping và giới hạn scope | Chỉ mở family khi đủ routine/GT; family ngoài scope route unmapped_event; chưa tuyên bố baseline tổng quát |

Khuyến nghị: tái dùng local cho kiểm contract, thu thêm routine đã review và thu hẹp scope
ban đầu; AIT là diagnostic/domain riêng trước khi có căn cứ kết hợp.

## Training readiness gate (§7)

| Gate | Trạng thái hiện tại |
|---|---|
| Bài toán anomaly ranking rõ | VERIFIED trong đặc tả |
| Contract V2, causal parity | Scaffold có unittest; target Python 3.12.3 và live parity UNKNOWN |
| Manifest/split group-temporal, dedup/near-template freeze | BLOCKED: thiếu raw trên máy; không tái dùng split V1 làm split V2 |
| Routine val/test và episode GT linkage | BLOCKED: thiếu cohort/entity đã review, GT cấp alert không đủ |
| Validation percentiles/threshold/weights, test freeze | Chưa thực hiện; không fit calibration khi chưa duyệt |
| Severity/cold guardrail và protocol metrics | Có test fixture và vá unmapped severity; chưa có metric dataset thực |
| Tài nguyên | Thiết kế 1 process/1 BLAS thread, cap state và số train rows; RSS fit UNKNOWN |
| Phê duyệt training | CHƯA CÓ; người dùng chỉ cho audit/scaffold/test |

**NOT READY** do thiếu baseline đại diện đã review, raw/provenance, split V2 đóng băng,
GT episode liên kết và phê duyệt. Unsupervised bỏ nhu cầu nhãn fit, không bỏ nhu cầu
dữ liệu normal/đại diện và ground truth để đánh giá ranking.

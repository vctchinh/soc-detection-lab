# Base AI V1 Pipeline · Báo cáo bàn giao

**READY FOR TRAINING — MODEL NOT TRAINED**

Pipeline multiclass 10 lớp đã triển khai và được kiểm tra bằng unit tests, dry run trên CSV thật và replay schema từ log raw. Đợt này không có lời gọi fit cho estimator, encoder hoặc scaler, smoke training, hyperparameter search, model artifact hoặc metric dự đoán. Đường training, evaluate và reload đã được triển khai và có guard. Việc nghiệm thu đường chạy sau fit thuộc lần huấn luyện được cho phép.

## Phạm vi và provenance

Áp dụng skill có frontmatter `siem-multiclass-training` tại `.agents/skills/skill-multiclass-training/SKILL_TRAIN_SIEM.md`. Workspace không có path `.agents/skills/siem-multiclass-training/SKILL.md`; đây là bản skill training tìm thấy tại vị trí thay thế. Đã đọc master prompt, README repo và các mục kết luận, feature compatibility, split, kế hoạch và blockers trong hai audit. Chỉ dẫn mới nhất yêu cầu dừng trước training nên deliverables phụ thuộc fitted artifact, model comparison thực nghiệm và test metrics được hoãn.

| Nguồn | Vai trò | Số dòng | Cột | SHA-256 |
|---|---|---:|---:|---|
| `../datasets/public/UNSW/UNSW_NB15_testing-set.csv` | Train* suy ra | 175.341 | 45 | `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` |
| `../datasets/public/UNSW/UNSW_NB15_training-set.csv` | Test* suy ra, khóa nhãn | 82.332 | 45 | `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` |

Tên vật lý được giữ theo nguồn. Vai trò suy ra theo kích thước và hai hash đã audit. Chưa có upstream manifest xác nhận provenance nên benchmark `diagnostic_only`. Dry run kiểm bytes/hash và hình dạng CSV của test. Nhãn test không được đưa vào loader chia tập, chọn model hay đánh giá. Target là `attack_cat`, `label` được dùng khi đọc train để kiểm consistency với taxonomy rồi loại khỏi X cùng `id`.

## Kết quả dry run

Chọn một trong 5 fold của StratifiedGroupKFold, seed 42, ưu tiên đủ 10 lớp rồi tối thiểu hóa sai lệch tỷ lệ chung và tỷ lệ theo lớp so với mục tiêu 20% validation. Khóa nhóm là fingerprint Pkt4 sau chuẩn hóa proto và `log1p` float32. Có **135.974 train (77,55%)**, **39.367 validation (22,45%)**, **61.836 nhóm train**, **15.498 nhóm validation**, **0 key nhóm chung**. Group key là proxy theo vector. Dataset không có capture/session ID để kiểm độc lập phiên.

| Lớp | Train | Validation |
|---|---:|---:|
| Normal | 44.384 | 11.616 |
| Analysis | 1.466 | 534 |
| Backdoor | 1.264 | 482 |
| DoS | 9.155 | 3.109 |
| Exploits | 25.737 | 7.656 |
| Fuzzers | 13.250 | 4.934 |
| Generic | 31.714 | 8.286 |
| Reconnaissance | 8.076 | 2.415 |
| Shellcode | 828 | 305 |
| Worms | 100 | 30 |

| Phép chiếu trước fitted preprocessing | Key trùng train/validation | Dòng validation có key train | Key mâu thuẫn nhãn train / validation |
|---|---:|---:|---:|
| Full42 | 0 | 0 | 1.255 / 517 |
| Flow6 | 0 | 0 | 572 / 326 |
| Pkt4 | 0 | 0 | 421 / 116 |
| Protocol-only | 4 | 39.367 | 3 / 3 |

Toàn bộ nguồn Train* theo Pkt4 có 537 key mâu thuẫn nhãn, liên quan 80.978 dòng. Không xóa hoặc gán lại các nhãn này. Protocol-only cố ý giữ làm baseline cùng tập, với toàn bộ validation là seen theo vector protocol, không đủ điều kiện thắng. Kết quả overlap hiện tại chỉ phản ánh biến đổi tất định trước fit. Lần training được duyệt sẽ tính thêm fingerprint ma trận CSR thực tế sau encoder/scaler; candidate có overlap sau biến đổi bị loại khỏi lựa chọn. Các lớp hiếm như Worms cần báo support và độ bất định. Audit UNSW cũ đã thấy shift và test overlap ở bộ feature rút gọn, nên test sau training phải báo seen/unseen theo chính X đã fit.

Evidence local `ml/reports/pipeline-dry-run/dry_run.json` và `ml/reports/pipeline-dry-run/split_manifest.json`. SHA-256 logic của manifest `26cba6322aed12c1da1e7b1c4e8c6b39a7ac6e774172de75e5e55808a9e130f9`.

## Kiến trúc và giao kèo vận hành

- `ml/configs/{datasets,features,training}.json` quản lý provenance, schema/feature sets, seed, worker và estimator. Registry tách dataset verifier/loader, derived features và estimator factories. Dtype và policy được khai báo riêng theo field. Missing, ngoài miền và schema sai là unsupported; zero thật được giữ; enum protocol rút gọn map TCP/UDP/ICMP/OTHER; one-hot sparse báo unseen category.
- Ứng viên mặc định cho lần chạy sau gồm Dummy prior và Logistic protocol-only, Logistic L2 có class weight và Random Forest có class weight trên Full42/Flow6. RF khai báo 100 cây, depth 12, leaf tối thiểu 5, subsample 0,7. Pkt4 hiện được khai báo và dùng để group split, có thể thêm ứng viên Pkt4 trong config riêng sau đó. XGBoost, SGD và search không nằm trong lần bàn giao này.
- Tương lai fit preprocessing trên train, khóa threshold từ validation tối đa hóa recall − FPR, chọn winner riêng Full42 và reduced theo Macro-F1 với tie-break binary/resource. Chấm test một lần theo selection đã freeze. Metric tương lai gồm 10-class confusion normalized/count, per-class AP/support/F1, Macro-F1, weighted F1, log loss/Brier, binary FPR/recall/AP và warm latency 1/128/512. AP tính one-vs-rest theo average precision, lớp thiếu support báo N/A. Đây là giao kèo code, chưa phải kết quả thực nghiệm.
- Bundle tương lai gắn model/preprocessing, feature schema, dependency pin, classes, split, dữ liệu, validation metrics và SHA-256. Load có flag tin cậy và kiểm checksum/phiên bản trước deserialize. Promote/rollback chỉ đổi con trỏ benchmark qua cập nhật nguyên tử và có cờ phê duyệt. So sánh validation yêu cầu cùng nguồn và cùng split; có delta F1 theo lớp. Tests đã kiểm guards và pointer logic, chưa có fitted bundle để kiểm load parity với model thật.

## Replay schema và bàn giao V2

Replay chỉ gọi `project_eve_flow` trên log đã có. Kết quả `ml/reports/eve-schema-replay.json` (evidence local) là 125.628/125.628 EVE flow đủ schema Flow6, 1.050 EVE event khác subtype bị bỏ qua, 934/934 alert Wazuh unsupported cho hợp đồng flow. Số dòng được score là 0. Đây là bằng chứng về hình dạng input. Audit trước cho biết R102 chiếm 98,57% flow raw. Không dùng phân bố này làm bằng chứng về độ chính xác trên hệ thống thật.

| Feature hoặc nhóm | Nguồn dự kiến, đơn vị/hướng | Trạng thái và bằng chứng cần có | Nhãn tương ứng |
|---|---|---|---|
| `proto` | EVE `proto`, enum | Kiểm alias, parser coverage và vocabulary cùng capture | UNSW theo flow; local chưa có |
| `dur` | EVE `flow.end - flow.start`, giây lẻ | DERIVABLE trên EVE, parity timeout/flow split cần đối chiếu. Không lấy `flow.age` nguyên | UNSW theo flow; local chưa có |
| `spkts,dpkts` | EVE counters client→server/server→client, packet | UNVERIFIED parity s/d, direction, drop/retransmission | UNSW theo flow; local chưa có |
| `sbytes,dbytes` | EVE counters hai chiều, byte | UNVERIFIED tầng đo byte, header, bypass và exporter boundaries | UNSW theo flow; local chưa có |
| Full42 history/state/service/TTL | EVE chi tiết giao dịch/capture, mỗi nguồn có scope riêng | Một số thiếu hoặc không tương thích. Cần exporter, semantics và split thời gian | UNSW có cột và label; local chưa có |
| Wazuh severity/MITRE/auth context | Wazuh alert/incident | Đơn vị khác completed flow; gán nhãn triage hoặc context riêng nếu mở rộng | UNSW không có label tương ứng |

Ưu tiên V2 là so exporter trên cùng capture, thu labeled benign/attack local ở cấp flow với capture/day độc lập, xác minh schema live qua export được phép, rồi bump contract và retrain. Kiểm regression trên holdout cũ và kết luận trên holdout mới. Việc dùng điểm UNSW để triển khai SIEM hiện là **NO-GO**.

## Kiểm thử, tài nguyên và đường dẫn

| Hoạt động đã thực hiện | Exit code / bằng chứng |
|---|---|
| `sha256sum` của CSV và hai audit | 0, hash khớp trước/sau |
| `python3 -m venv --without-pip .venv`, bootstrap pip trong venv, cài dep được pin | 0, `.venv/bin/python -m pip check` báo môi trường nhất quán |
| Unit test lần đầu | 1, assertion kiểm chữ hoa không khớp thông báo gate |
| Unit test sau khi sửa | 0, **9/9**. Bao gồm tripwire chặn mọi `fit` ở dry-run test, split, checksum, extension contract, class alignment và rollback |
| `siem_ml.cli --help` | 0, hiển thị đủ 8 lệnh |
| Real dry run theo lệnh dưới đây | 0, 1 phút 35,52 giây wall, 294.176 KiB RSS đỉnh (~287,3 MiB). RAM khả dụng 3.182.064 KiB, soft budget 1.572.864 KiB, một worker |
| Real dry run lặp lại vào `/tmp/siem-base-v1-final-dry-run` | 0, 100,77 giây wall, 294.432 KiB RSS đỉnh. Split, hash config và các số đếm giống lần đầu |
| Replay schema raw-only | 0, số đếm trong JSON evidence. Không dùng snapshots |
| Kiểm tra source | `git diff --check`, kiểm JSON, báo cáo trước và model artifact path cuối phiên |

```bash
export PYTHONPATH=ml/src
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python -B -m unittest discover -s ml/tests -v
/usr/bin/time -v .venv/bin/python -B -m siem_ml.cli dry-run --out ml/reports/pipeline-dry-run
```

Lệnh dry run cuối yêu cầu thư mục mới. Có thể thay `--out /tmp/siem-base-v1-preflight-new` khi tái chạy. Phiên bản đo được Python 3.12.3, NumPy 2.2.6, SciPy 1.15.3, scikit-learn 1.6.1, joblib 1.4.2 và threadpoolctl 3.6.0. Soft budget không phải hard limit. Báo cáo cũ giữ checksum `986320bc7b5f89078ec9b96d01dcfeb6282a32e722770c3c0d61c353adcac259` và `6e65b8bd126513efda54a74ad0373b899efcc81d89a627469c80655909cb7797`.

## Lệnh huấn luyện sau khi được phê duyệt

Chạy từ root repo với virtualenv và biến môi trường ở trên. **Chưa chạy các lệnh này trong đợt bàn giao.**

```bash
.venv/bin/python -B -m siem_ml.cli train --config ml/configs/training.json \
  --data-root ../datasets/public/UNSW --artifact-root ml/artifacts \
  --run-id run-001 --execute-training
.venv/bin/python -B -m siem_ml.cli evaluate ml/artifacts/base-ai-v1/run-001 \
  --data-root ../datasets/public/UNSW --out ml/reports/run-001-test \
  --release-test --trust-local-artifact
```

Với run ID mới, xem `selection.json` để lấy đường dẫn winner, rồi chạy `validate-artifact` và `predict-file` trong process mới trước khi xác nhận acceptance sau fit. Lệnh load, prediction, compare, promote, rollback và cách mở rộng nằm ở [README](../README.md).

**READY FOR TRAINING — MODEL NOT TRAINED**

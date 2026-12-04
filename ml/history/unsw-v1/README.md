> Lưu trữ lịch sử UNSW-NB15. Cấu hình và lệnh bên dưới ghi lại pipeline cũ. Pipeline active hiện dùng AIT-ADS.

# Base AI V1 · UNSW-NB15 multiclass

Trạng thái bàn giao **READY FOR TRAINING — MODEL NOT TRAINED**. Pipeline dành cho benchmark chẩn đoán offline, gồm 10 lớp `attack_cat`. Xem [báo cáo bàn giao](../../reports/BASE_AI_V1_PIPELINE_REPORT.md) và [kiểm toán UNSW](../../../UNSW_NB15_AUDIT.md).

Lệnh bên dưới chạy từ root repository trên Linux với Python 3.12. Virtualenv hiện tại đã cài dependency. Khi tái tạo, dùng Python có `ensurepip`, hoặc bootstrap pip trong virtualenv bằng công cụ cài đặt được chấp thuận.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r ml/requirements.txt
export PYTHONPATH=ml/src
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python -B -m unittest discover -s ml/tests -v
.venv/bin/python -B -m siem_ml.cli dry-run --out /tmp/siem-base-v1-preflight-new
```

`dry-run` kiểm checksum, số dòng và header hai CSV, chỉ dùng nhãn từ nguồn train để chia nhóm. Không fit scaler, encoder hay estimator. Thư mục đích phải chưa tồn tại. `split_manifest.json` dùng vị trí dòng data 0-based, bỏ header và gắn SHA-256 của nguồn. File vật lý `testing-set.csv` là train suy ra, file vật lý `training-set.csv` là test suy ra. Nếu khác hash, không đổi config để bỏ qua lỗi. Đối chiếu nguồn rồi lập manifest mới.

## Lần chạy huấn luyện sau khi được phép

Các lệnh trong mục này là lệnh vận hành tương lai. Dùng run ID mới ở mỗi lần chạy. Giữ và đối chiếu dry-run manifest trước khi bật training, với cùng config và input. Training xác minh lại dữ liệu và tái tạo split theo seed 42.

```bash
export PYTHONPATH=ml/src
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python -B -m siem_ml.cli train --config ml/configs/training.json \
  --data-root ../datasets/public/UNSW --artifact-root ml/artifacts \
  --run-id run-001 --execute-training
.venv/bin/python -B -m siem_ml.cli evaluate ml/artifacts/base-ai-v1/run-001 \
  --data-root ../datasets/public/UNSW --out ml/reports/run-001-test \
  --release-test --trust-local-artifact
```

Lệnh thứ nhất fit các ứng viên tuần tự rồi tạo `selection.json` từ validation. Lệnh thứ hai lấy hai winner từ selection đã khóa, đăng ký lần mở test và sinh `test_metrics.json`, hai bảng comparison, per-class, confusion matrices và resources. Khi đánh giá lỗi sau khi tạo `test-release.json`, xem nguyên nhân và quyết định cách xử lý trước khi dùng lại holdout. V1 không tự mở test lần hai. Lịch sử test đã mở chỉ dùng để so regression về sau, cần holdout mới cho kết luận độc lập.

Chọn đường dẫn đúng từ `selection.json`. Ví dụ bên dưới dùng ứng viên Flow6 Random Forest để minh họa đường dẫn. File NDJSON dự đoán phải có đúng sáu khóa `proto,dur,spkts,dpkts,sbytes,dbytes` đối với Flow6, không kèm ID hay target. Dùng feature export UNSW tương ứng với contract, giữ test cho lần đánh giá đã duyệt.

```bash
.venv/bin/python -B -m siem_ml.cli validate-artifact ml/artifacts/base-ai-v1/run-001/flow6_random_forest
.venv/bin/python -B -m siem_ml.cli predict-file ml/artifacts/base-ai-v1/run-001/flow6_random_forest \
  --input /tmp/unsw-flow6-input.jsonl --output /tmp/unsw-flow6-scores.jsonl --trust-local-artifact
.venv/bin/python -B -m siem_ml.cli compare \
  ml/artifacts/base-ai-v1/run-001/flow6_logistic ml/artifacts/base-ai-v1/run-001/flow6_random_forest
```

Chỉ dùng joblib do pipeline tin cậy tạo. Checksum kiểm tính toàn vẹn file và không phải chữ ký chứng thực publisher. `predict-file` tách unsupported khỏi 10 lớp, xuất schema/version, lớp, score theo taxonomy, attack score và lý do. Score là đầu ra model class-weighted chưa hiệu chỉnh. `validate-artifact` chỉ đọc manifest và checksum. Đường load với trust mới deserialize. Promotion chỉ đổi con trỏ benchmark và yêu cầu bundle thuộc tập winner hợp lệ.

```bash
.venv/bin/python -B -m siem_ml.cli promote base-ai-v1/run-001/flow6_random_forest --approve-benchmark
.venv/bin/python -B -m siem_ml.cli rollback --approve-benchmark
```

Rollback cần có phiên bản trước trong pointer. Các bundle `ml/artifacts/<version>/<run>/<candidate>/` dùng thư mục bất biến, gồm fitted preprocessing/model, contract, thứ tự lớp, config, split, provenance, validation metrics, hashes và dependency versions. Frozen test outcomes lưu riêng. Có thể đọc bundle cũ bằng dependency pin và plugin đúng phiên bản, kể cả khi config mặc định đã đổi.

## Cấu trúc và mở rộng

| Module | Trách nhiệm |
|---|---|
| `datasets.py` | Loader và verifier registry, kiểm tra hash/schema/target, đọc dòng và tạo mảng hữu hạn |
| `features.py` | Contract, parse/transform dùng lại, registry derived, projection EVE offline |
| `splitting.py` / `preprocessing.py` | Split theo fingerprint, kiểm overlap, encode thưa và scale train-only |
| `estimators.py` / `training.py` | Estimator factory, preflight, fit có cờ explicit, chọn winner theo validation và ghi tài nguyên |
| `evaluation.py` / `benchmark.py` | Metric/lát cắt, one-time holdout release, export JSON/CSV và timing |
| `artifacts.py` / `prediction.py` | Publish bất biến, check SHA, versioning, compare/promote/rollback, chấm batch offline |

- **Feature mới từ cột hiện có:** đăng ký hàm versioned hoặc dùng `sum_pair_v1`, khai báo dependencies và định nghĩa trong bản sao `features.json`, bump version contract, thêm ứng viên vào config, chạy dry run và full offline retrain. Giữ plugin cũ nếu bundle cũ từng phụ thuộc vào plugin đó.
- **Nguồn mới:** đăng ký cặp verifier/loader bằng `register_loader`, tạo manifest ghi checksum/provenance và trả `Table(features, labels)` cùng taxonomy V1. Split hiện tại dùng fingerprint. Khi có capture/site/day thật, bổ sung split policy theo nhóm đó trước khi dùng làm holdout kết luận.
- **Estimator mới:** `register_estimator` với constructor tương thích `fit/predict_proba/classes_`, có cấu hình scaling và parallel riêng. Đăng ký plugin trong một package bootstrap/import cục bộ dùng ở training và reload, khai báo version bằng tên mới khi thay thuật toán hoặc semantics. Không eval động từ JSON.
- **Thay đổi taxonomy hoặc feature ngoài UNSW:** cần contract mới và nhãn tương ứng. Không cập nhật RF in-place. Không đưa alert severity/MITRE/auth counters vào bảng UNSW bằng imputation. Thêm nguồn local có nhãn theo flow hoặc dùng module context riêng khi được giao.
- **Kết quả:** đối chiếu validation cùng split/hash bằng `compare`, kiểm F1 từng lớp và support. Giữ lineage của run cũ. Kiểm định producer parity, schema live và holdout local độc lập trước khi xem xét deployment.

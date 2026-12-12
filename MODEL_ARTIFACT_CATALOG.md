# Model Artifact Catalog

**12/12/2026 · Gói runtime Local SOC Demo.** `local-demo-runtime-20261212.tar.gz` chứa **41 file frozen** cùng `MANIFEST.json`, `SHA256SUMS`, `requirements.txt` và `RESTORE.md`. Dung lượng 919.609 byte. SHA-256 của archive là `98c703a963f387ae20c1a29452587140d52d2b5f9a7eb9d8563d01845ddf2042`. Bản đã kiểm nằm trong `~/SIEM/pre-integration-cleanup-20261212/distribution/`. Thành viên lấy bundle từ người quản lý workspace qua kênh nội bộ. [Hướng dẫn ML](ml/README.md)

| Bundle | Vị trí sau khi phục hồi | SHA-256 file model |
| --- | --- | --- |
| V1 Semantic Annotation D Extra Trees | `soc-detection-lab/ml/artifacts/v1-improvement/semantic-002/annotation/bundles/D_extra_trees/bundle.joblib` | `761fe6b4c5ce5a11acca261cc6d3db81d21ec9536a21a48cacb26621f0c34f79` |
| V1 Frozen Interval | `soc-detection-lab/ml/artifacts/ait-base-ai-v1/interval-002/rule_aware/bundle.joblib` | `bd47a02d22e4d6015a1791520920d427104840175b331a92bd8e95a667ba9961` |
| V1 Frozen Annotation | `soc-detection-lab/ml/artifacts/ait-base-ai-v1/annotation-002/random_forest/bundle.joblib` | `c8685832bd192f74be062c255fea065f461b8ad209a3b68d3fecee0d743ae025` |
| V2 H-G2 Pooled Host | `datasets/local-adaptation/prepared/agent001-20261212T083705117816262Z/local-H-G2.joblib` | `b1ec99786033b5f067bcb295503b8f35a139230e04229591f90330caf87d907e` |

- **V1.** Mỗi bundle giữ đủ 12 file theo kiểm tra strict của loader. `bundle.joblib` chứa estimator và fitted preprocessor. `feature_schema.json`, `class_mapping.json`, `metadata.json`, `dependencies.json` và các manifest giữ contract, taxonomy, cấu hình, checksum và provenance. Interval dùng ngưỡng frozen 0,80. Annotation frozen và D Extra Trees mặc định 0,50. Với D Extra Trees, temperature và ngưỡng thay thế 0,90 được lưu trong metadata, chỉ áp dụng qua cờ opt-in hiện có. Semantic Interval C Extra Trees thuộc kho nghiên cứu.
- **V2.** Cùng run Host có `inventory.json`, `admission.json`, `local-H-G2-pooled-calibration.json` cùng `feature_contracts.json` trong sibling `...Z-analysis`. Pooled ECDF có 365 điểm và SHA-256 `14f8d53e3b0310fb184a225fafb6bebd26ebffb73d627fb207ee9e5b13ed8115`. `inventory.json` giữ nguyên pin của run đầy đủ. Loader inference chỉ mở năm file đã đóng gói, còn các file được pin để đánh giá nằm trong archive nghiên cứu. Hồ sơ demo giữ V2 Host ở `EXPERIMENTAL_SHADOW_MODE`. [Config runtime](ml/v2/config/local_host_shadow.json)
- **Phạm vi.** Gói chứa model, metadata cần cho loader, checksum và tài liệu cài đặt. Không có raw dataset/capture, analyst labels, checkpoint live, approval hoặc journal. Network experimental và baseline TCP đông cứng vẫn nằm trong kho nghiên cứu. Cả hai chưa cần cho demo Host. Gói được kiểm từ danh sách file cho phép và quét các JSON metadata trước khi đóng archive.

## Phục hồi

Chuẩn bị một workspace có checkout `soc-detection-lab/` và cây `datasets/` bên cạnh. Gói dùng source của branch cleanup. Manifest có **54 source hash** để so với checkout, bao gồm V1/V2 runtime, feature config, policy và ba dependency semantic. Cài Python Linux 3.12.3 có `venv` và năm package pin trong requirements. Sau đó, từ gốc checkout chạy các lệnh dưới. Dùng bundle từ nguồn nội bộ đã xác minh trước khi nạp Joblib. [Dependencies](ml/requirements.txt)

```bash
umask 077
workspace=$(cd .. && pwd)
dist="$workspace/pre-integration-cleanup-20261212/distribution"
(cd "$dist" && sha256sum -c SHA256SUMS)
stage=$(mktemp -d)
tar -xzf "$dist/local-demo-runtime-20261212.tar.gz" --keep-old-files -C "$stage"
package="$stage/local-demo-runtime-20261212"
(cd "$package" && sha256sum -c SHA256SUMS)

python3 - "$package" "$workspace" <<'PY'
import hashlib
import json
from pathlib import Path
from shutil import copy2
import sys

package, workspace = map(Path, sys.argv[1:])
manifest = json.loads((package / 'MANIFEST.json').read_text())

def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

for name, expected in manifest['source_sha256'].items():
    if sha256(workspace / 'soc-detection-lab' / name) != expected:
        raise SystemExit(f'Source mismatch: {name}')
for name, expected in manifest['files'].items():
    destination = workspace / name
    if destination.is_symlink() or (destination.exists() and sha256(destination) != expected):
        raise SystemExit(f'Destination differs: {destination}')
for name, expected in manifest['files'].items():
    destination = workspace / name
    if not destination.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        copy2(package / name, destination)
    if sha256(destination) != expected:
        raise SystemExit(f'Restored file mismatch: {destination}')
PY
```

Các lệnh replay offline và ví dụ V1/V2 dùng file Manager JSONL đã được duyệt nằm trong ML README. Bản clone chỉ có source. Các snapshot dùng để đo chất lượng được cấp riêng theo quyền của từng thành viên. [Câu lệnh inference](ml/README.md#phục-hồi-và-chạy-inference-offline)

## Evidence

Các liên kết nghiên cứu và evidence trong hai báo cáo tổng kết dùng layout local. Báo cáo chi tiết và archive được cấp riêng qua người quản lý workspace. Dùng `~/SIEM/pre-integration-cleanup-20261212/backup/SHA256SUMS` xác minh archive trước khi giải nén vào workspace riêng. Archive dùng prefix `soc-detection-lab/`, `datasets/` và `evidence/`. [Tổng kết V1](ml/reports/BASE_AI_V1_CONSOLIDATED_EVALUATION_REPORT.md) · [Tổng kết V2](ml/reports/BASE_AI_V2_CONSOLIDATED_FINAL_REPORT.md)

| Nội dung | Vị trí và cách đối chiếu |
| --- | --- |
| V1 frozen, local, semantic và các thí nghiệm | `frozen-research.tar.gz` chứa cây `ml/artifacts/`, `ml/outputs/base-ai-v1/`, `ml/reports/generated/` và `evidence/`. Với semantic dùng `deliverable_checksums.json`. |
| V2 Local Evaluation, ranking và live | Cùng archive chứa `datasets/local-adaptation/`, `ml/outputs/base-ai-v2/` và live tar gốc. Dùng run `inventory.json`, analysis `SHA256SUMS`, provenance nhãn khóa và live `EVIDENCE-SHA256SUMS`. |
| V2 Network nghiên cứu | Cây `ml/outputs/base-ai-v2/{generalized-20261209,alert-prioritization-v2-20261208,network-domain-remediation-20261209,quality-completion-20261208}/` trong archive. Phục hồi đúng relative path của registry khi cần replay nghiên cứu. |
| Cache và dry-run lịch sử | Các bản orig ở `archive/soc-detection-lab/ml/artifacts/work/{ait-cache-v1,dry-run-v1,dry-run-v2}/`, cũng có trong `frozen-research.tar.gz`. Giữ manifest riêng cho từng lần chạy. Cache TXT active vẫn ở working repository. |

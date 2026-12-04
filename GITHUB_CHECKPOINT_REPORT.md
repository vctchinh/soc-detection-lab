# GitHub checkpoint · AIT Base AI V1 ổn định

Kiểm tra ngày 05/12/2026.

**Sẵn sàng để duyệt và push checkpoint source code.** Dataset được chia sẻ riêng và mỗi thành viên tự train. Model V1 giữ trạng thái thử nghiệm. Đợt chuẩn bị này không tạo archive model hay GitHub Release.

## Git status

- Branch local `main` theo dõi `origin/main`. HEAD và đầu nhánh remote đã kiểm tra đều là `fc83ff88f0b8ca26d963dc81a8ca66a43987ab14`. Ahead/behind tại thời điểm kiểm tra đều bằng 0.
- Remote fetch và push `https://github.com/vctchinh/soc-detection-lab.git`. Chưa thấy nhánh `checkpoint/ait-base-v1` hoặc tag `ai-v1.0.0` trên remote lúc kiểm tra.
- Index ban đầu rỗng. Index hiện tại chỉ có năm bước bỏ tracking ở dưới. Blob nguồn và báo cáo được kiểm bằng index tạm. Chưa có commit, push hoặc tag mới.

## Danh sách đề xuất cho commit

Preview so với HEAD gồm **59 tệp thêm, 2 tệp sửa và 5 mục bỏ tracking**. Hai tệp sửa là `.gitignore` và `README.md`. Source, config, audit tools, tests, skills, Master Prompt và snapshot source UNSW được giữ. Các báo cáo Markdown chỉ sửa tham chiếu local khi cần. Số liệu thực nghiệm được giữ nguyên.

<details>
<summary>59 tệp thêm</summary>

- `.agents/skills/ait-dataset-trainning/SKILL.md`
- `.agents/skills/siem-alert-trainning/SKILL.md`
- `AIT_ADS_AUDIT.md`
- `DATASET_AUDIT_SIEM.md`
- `GITHUB_CHECKPOINT_REPORT.md`
- `MASTER_TRAIN_SIEM_AIT_PROMPT.md`
- `UNSW_NB15_AUDIT.md`
- `audit_tools/ait_ads_audit.py`
- `audit_tools/ait_ads_parity.py`
- `audit_tools/ait_ads_upstream_labels.py`
- `audit_tools/dataset_audit.py`
- `audit_tools/dataset_checks.py`
- `audit_tools/report_tables.py`
- `audit_tools/unsw_audit.py`
- `audit_tools/unsw_report_tables.py`
- `ml/README.md`
- `ml/configs/datasets.json`
- `ml/configs/features.json`
- `ml/configs/training.json`
- `ml/history/unsw-v1/README.md`
- `ml/history/unsw-v1/configs/datasets.json`
- `ml/history/unsw-v1/configs/features.json`
- `ml/history/unsw-v1/configs/training.json`
- `ml/history/unsw-v1/src/siem_ml/__init__.py`
- `ml/history/unsw-v1/src/siem_ml/artifacts.py`
- `ml/history/unsw-v1/src/siem_ml/benchmark.py`
- `ml/history/unsw-v1/src/siem_ml/cli.py`
- `ml/history/unsw-v1/src/siem_ml/common.py`
- `ml/history/unsw-v1/src/siem_ml/datasets.py`
- `ml/history/unsw-v1/src/siem_ml/estimators.py`
- `ml/history/unsw-v1/src/siem_ml/evaluation.py`
- `ml/history/unsw-v1/src/siem_ml/features.py`
- `ml/history/unsw-v1/src/siem_ml/prediction.py`
- `ml/history/unsw-v1/src/siem_ml/preprocessing.py`
- `ml/history/unsw-v1/src/siem_ml/splitting.py`
- `ml/history/unsw-v1/src/siem_ml/training.py`
- `ml/history/unsw-v1/tests/test_pipeline.py`
- `ml/reports/AIT_BASE_AI_V1_PIPELINE_REPORT.md`
- `ml/reports/AIT_BASE_AI_V1_REPORT.md`
- `ml/reports/AIT_BASE_AI_V1_REPRODUCIBILITY_REPORT.md`
- `ml/reports/AIT_BASE_AI_V1_RETRAIN_REPORT.md`
- `ml/reports/AIT_BASE_AI_V1_STABILIZATION_REPORT.md`
- `ml/reports/BASE_AI_V1_PIPELINE_REPORT.md`
- `ml/requirements.txt`
- `ml/src/siem_ml/__init__.py`
- `ml/src/siem_ml/alerts.py`
- `ml/src/siem_ml/artifacts.py`
- `ml/src/siem_ml/benchmark.py`
- `ml/src/siem_ml/cli.py`
- `ml/src/siem_ml/common.py`
- `ml/src/siem_ml/datasets.py`
- `ml/src/siem_ml/estimators.py`
- `ml/src/siem_ml/evaluation.py`
- `ml/src/siem_ml/features.py`
- `ml/src/siem_ml/prediction.py`
- `ml/src/siem_ml/preprocessing.py`
- `ml/src/siem_ml/splitting.py`
- `ml/src/siem_ml/training.py`
- `ml/tests/test_pipeline.py`

</details>

Năm mục sau được bỏ khỏi Git index bằng `git rm --cached`. SHA-256 từng tệp trên đĩa giữ nguyên sau thao tác.

- `docs/screenshots/day6/correlation-rule-100111.png:Zone.Identifier`
- `docs/screenshots/day6/mitre-attack-matrix.png:Zone.Identifier`
- `docs/screenshots/day6/soc-dashboard.png:Zone.Identifier`
- `docs/screenshots/day6/threat-hunting-tiered-alerts.png:Zone.Identifier`
- `wordlists/pass_r8_note.txt`

## Quy tắc ignore và nội dung giữ local

| Phạm vi | Quy tắc chính |
| --- | --- |
| Runtime và cache Python | `.venv/`, `venv/`, `__pycache__/`, bytecode, cache test và linter |
| ML runtime | `ml/artifacts/`, `ml/cache/`, `ml/outputs/`, `models/`, `runs/`, `checkpoints/`, model binary như Joblib, Pickle, ONNX, PyTorch và dữ liệu cache NumPy/Parquet |
| Dữ liệu và capture | `datasets/`, `raw/`, `snapshots/`, `logs/`, raw Wazuh `alerts.json`, Suricata `eve.json`, PCAP và log |
| Kết quả được sinh | `ml/reports/generated/`, `ml/reports/pipeline-dry-run/`, `ml/reports/eve-schema-replay.json`, JSONL prediction/shadow theo tên |
| Cấu hình riêng | `.env` và biến thể, biến thể `*.local.*` theo định dạng config, file credentials/secrets, private key và certificate; giữ các mẫu env được chỉ định |
| Tệp tạm và cục bộ | `tmp/`, `.tmp/`, swap/backup, metadata Windows `*:Zone.Identifier`, ghi chú wordlist `wordlists/pass*.txt` |

Đã kiểm với `git check-ignore` trên các mẫu đại diện. `git ls-files -ci --exclude-standard` rỗng sau khi bỏ tracking. Thư mục `../datasets/` vốn nằm ngoài repository. Dataset, fitted bundles, test release JSON, cache và prediction JSONL vẫn ở máy local. Cấu hình mẫu env, source configuration và test fixtures hiện có được giữ trong phạm vi chuẩn bị commit.

## Kiểm tra bảo mật và kích thước

- Gitleaks 8.30.1 đã quét lại lịch sử Git có sẵn qua `--all --full-history` và cây tệp của checkpoint, với redaction bật. Không phát hiện secret theo các quy tắc của công cụ. Rà soát bổ sung tên tệp/key/certificate, credential literal và raw log. Một số chuỗi token trong source lab đã track từ trước có dấu hiệu fixture mock. Không có giá trị credential được ghi trong báo cáo này. Gitleaks không xác minh tính hoạt động của credentials và không OCR ảnh lịch sử.
- Ghi chú `wordlists/pass_r8_note.txt` đã có trong commit `fc83ff8`. Checkpoint bỏ tracking để giữ ghi chú nội bộ ở máy local. Bỏ tracking không xóa bản lịch sử. Nếu người quản trị xác nhận ghi chú hoặc fixture từng trỏ tới credential còn dùng được, cần revoke hoặc rotate trước khi xử lý lịch sử. [Hướng dẫn của GitHub](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).
- Tệp lớn nhất trong thay đổi là `DATASET_AUDIT_SIEM.md` với **354.271 byte**. Không có tệp thay đổi từ 1 MiB trở lên. Blob lớn nhất trong lịch sử reachable trước checkpoint là 427.604 byte, thuộc ảnh tài liệu cũ. Không cần Git LFS cho checkpoint này.
- `git diff --check`, `git diff --cached --check` và diff của index tạm đã được kiểm. Thử nghiệm logic ML và cấu hình SIEM giữ nguyên.

## Tests, artifact và tái tạo

| Kiểm tra | Kết quả |
| --- | --- |
| Unit tests AIT active | 19/19 đạt |
| Unit tests UNSW lịch sử | 9/9 đạt |
| Kiểm tra dependency của virtualenv | `pip check` đạt |
| Kiểm tra bundle local | Cả hai bundle qua bộ xác minh checksum và contract của `validate-artifact` |

| Bundle local trong `ml/artifacts/ait-base-ai-v1/` | Tổng bytes | SHA-256 `bundle.joblib` | SHA-256 `SHA256.json` |
| --- | ---: | --- | --- |
| `interval-002/rule_aware/` | 528.269 | `bd47a02d22e4d6015a1791520920d427104840175b331a92bd8e95a667ba9961` | `b5aebde49aafd9bc8c448a73808465239b37d0f8ae3b756e91286803edcba539` |
| `annotation-002/random_forest/` | 582.346 | `c8685832bd192f74be062c255fea065f461b8ad209a3b68d3fecee0d743ae025` | `35c017bf544ecf180b5481f86b2507ce36e4a4be303f3ad5ba2639e378fbc5b2` |

Không gửi bundle hoặc dataset cùng Git. [README ML](ml/README.md) ghi runtime, layout nhận dữ liệu, nguồn và license AIT-ADS, cách chạy dry-run → pilot → train → evaluate → validate/reload, inference và rollback benchmark. Các đường dẫn artifact trong báo cáo được đánh dấu local để người đọc trên GitHub biết cách tái tạo. Cấu hình active dùng tám TXT từ dataset root và default tương đối `../datasets/public/AIT-ADS`. Có thể đổi root qua `--data-root`. Không có đường dẫn input cố định trong `/tmp` hoặc thư mục home của máy. `TemporaryDirectory` chỉ tạo vùng ghi cache cạnh thư mục output. Không yêu cầu capture Wazuh local để train.

## Lệnh Git dự kiến sau khi duyệt

Các lệnh dưới đây dành cho lần thao tác tiếp theo, từ worktree hiện tại có năm mục bỏ tracking đã staged.

```bash
git switch -c checkpoint/ait-base-v1
git add -- .gitignore README.md GITHUB_CHECKPOINT_REPORT.md \
  .agents/skills AIT_ADS_AUDIT.md DATASET_AUDIT_SIEM.md UNSW_NB15_AUDIT.md \
  MASTER_TRAIN_SIEM_AIT_PROMPT.md audit_tools ml/README.md ml/requirements.txt \
  ml/configs ml/history ml/reports ml/src ml/tests
git diff --cached --name-status
git diff --cached --check
git commit -m "feat(ml): complete AIT-ADS Base AI V1 training and evaluation"
git push -u origin checkpoint/ait-base-v1
```

Mở PR từ nhánh checkpoint vào `main`. Sau khi branch đã merge, lấy SHA checkpoint từ PR đã merge rồi tạo tag annotated đúng commit đó.

```bash
git fetch origin main
read -r -p 'SHA checkpoint đã merge: ' checkpoint_commit
git merge-base --is-ancestor "$checkpoint_commit" origin/main &&
  git tag -a ai-v1.0.0 "$checkpoint_commit" -m "AIT Base AI V1 source checkpoint" &&
  git push origin refs/tags/ai-v1.0.0
```

Ba thành viên có thể tách từ checkpoint đã merge. Thành viên 1 làm `feat/ai-v2`. Thành viên 2 làm `feat/siem-integration`. Thành viên 3 tách `feat/risk-engine` và `feat/dashboard` để review riêng. Chốt hợp đồng alert, score và trạng thái abstain bằng fixture tổng hợp trước khi nối các module. Các PR vào `main` chạy unit tests và review chéo.

**Blocker cho commit source:** chưa phát hiện trong phạm vi đã kiểm. Việc tải dữ liệu theo kênh riêng và review của nhóm vẫn là điều kiện để bắt đầu các lần train mới. Không push model, dataset hoặc cache.

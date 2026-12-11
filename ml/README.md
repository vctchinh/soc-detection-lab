# AIT-ADS Base AI V1

Pipeline thử nghiệm offline cho Wazuh native và Suricata EVE. Cấu hình active chỉ dùng AIT-ADS. Pipeline UNSW trước đây nằm trong [lịch sử](history/unsw-v1/README.md), cùng [báo cáo cũ](reports/BASE_AI_V1_PIPELINE_REPORT.md).

- **Interval** dự đoán nhóm phase có nhãn thời gian, trong tập alert thuộc một phase được hỗ trợ.
- **Annotation** dự đoán loại annotation dương trên tập con có annotation upstream khớp theo thứ tự. Target này dùng taxonomy và artifact riêng.
- `unknown` nghĩa là model abstain theo ngưỡng chọn trên validation. `unsupported` nghĩa là adapter không xử lý được input. `scored_with_unknown_categories` vẫn có kết quả với các category chưa có trong vocabulary train. `duplicate` biểu thị event canonical đã gặp trong bộ đệm dedup offline.

Xem [báo cáo ổn định pipeline](reports/AIT_BASE_AI_V1_STABILIZATION_REPORT.md), [kết quả clean retrain](reports/AIT_BASE_AI_V1_RETRAIN_REPORT.md) và [đối chiếu tái lập](reports/AIT_BASE_AI_V1_REPRODUCIBILITY_REPORT.md). Hai báo cáo của lần chạy trước đây được giữ làm bằng chứng lịch sử.

## Cài đặt

Dùng Linux và Python 3.12.3 để khớp runtime của V1. Chạy từ root repository.

```bash
python3.12 --version
python3.12 -m venv .venv
.venv/bin/python -m pip install -r ml/requirements.txt
.venv/bin/python -m pip check
```

## Chuẩn bị dữ liệu

Nhận dataset qua kênh chia sẻ của nhóm và đặt trong thư mục `datasets/` ở gốc repository theo cấu trúc sau. Giữ nguyên tám tệp annotation TXT đã giải nén. Loader xác minh byte của cả bộ dữ liệu trước khi tạo cache. Nếu dataset ở vị trí khác, đặt biến `root` trong ví dụ theo vị trí đó và truyền `--data-root` cho `prepare` và `dry-run`.

```text
datasets/public/AIT-ADS/
├── ait_ads/          # 16 file JSONL nguyên bản
├── labels.csv
└── alerts_csv/       # 8 tệp <scenario>_alerts.txt nguyên bản
datasets/raw/     # Capture Wazuh của thành viên, dùng cho shadow replay
```

AIT Alert Data Set v1 do Max Landauer, Florian Skopik và Markus Wurzenberger công bố theo CC BY 4.0. Các TXT annotation khớp byte với các member trong ZIP tham chiếu của tác giả ở commit `ce927ddaeaa674f6909e1de676fa7dc293e393bd`, SHA-256 `2bf1a81527a3fe15d92079a7834c9d77c5305546e15569657d2097d6294825c3`. Registry `ml/configs/datasets.json` khóa SHA-256 của 25 tệp đầu vào. Giữ nguyên bytes của file khi chia sẻ, bao gồm line endings. [Dataset, Zenodo DOI 10.5281/zenodo.8263181](https://zenodo.org/records/8263181), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), [archive annotation đã ghim](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/alerts_csv/alerts_csv.zip).

Mỗi TXT dùng UTF-8, dấu phẩy và LF. Header chính xác là `time,name,ip,host,short,time_label,event_label`. Loader đọc theo scenario, đối chiếu thứ tự Wazuh rồi AMiner và từ chối thiếu file, khác hash, sai schema hoặc không khớp alert. Dấu `-` biểu thị thiếu annotation dương.

## Tái tạo artifact V1

Các đường dẫn `ml/artifacts/` trong báo cáo là kết quả local của lần chạy đã ghi nhận. Clone GitHub chỉ có source và báo cáo. Chạy các lệnh sau để tạo artifact mới tại máy của thành viên. Shadow replay là bước tùy chọn khi có capture Wazuh riêng.

```bash
export PYTHONPATH=ml/src
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
py=.venv/bin/python
work=ml/artifacts/work
root=datasets/public/AIT-ADS
cache="$work/ait-cache-v1-txt"
plan="$work/plan-txt-next"
mkdir -p "$work"

"$py" -B -m unittest discover -s ml/tests -v
# Chỉ định cache chưa tồn tại để tạo cache mới. Dry-run cũng có thể tạo cache này.
"$py" -B -m siem_ml.cli prepare --data-root "$root" --cache "$cache"
"$py" -B -m siem_ml.cli dry-run --data-root "$root" --cache "$cache" --out "$plan"

for policy in interval annotation; do
  pilot="$work/pilot-$policy-next.json"
  "$py" -B -m siem_ml.cli pilot --cache "$cache" --plan "$plan" --policy "$policy" \
    --out "$pilot" --execute-training
  "$py" -B -m siem_ml.cli train --cache "$cache" --plan "$plan" --policy "$policy" \
    --pilot "$pilot" --run-id "$policy-next" --execute-training
  run="ml/artifacts/ait-base-ai-v1/$policy-next"
  candidate=$("$py" -c 'import json,sys; print(json.load(open(sys.argv[1]))["winner"])' "$run/selection.json")
  bundle="$run/$candidate"
  "$py" -B -m siem_ml.cli validate-artifact "$bundle"
  "$py" -B -m siem_ml.cli evaluate "$run" --cache "$cache" --out "$run/test.json" \
    --release-test --trust-local-artifact
  "$py" -B -m siem_ml.cli verify-reload "$bundle" --cache "$cache" --out "$run/reload.json" \
    --trust-local-artifact
  # Chỉ chạy khi có dữ liệu local Wazuh.
  # "$py" -B -m siem_ml.cli shadow-replay "$bundle" --input datasets/raw \
  #   --out "$work/shadow-$policy-next.jsonl" --stats "$run/shadow.json" --trust-local-artifact
done
```

Chọn cache, plan, pilot output và run ID mới khi cần thực thi lại. Cache ZIP V1 được giữ làm bằng chứng lịch sử. Cache TXT khóa checksum nguồn, parser và feature/label contracts. Các run clean retraining trong đợt stabilization là `interval-002` và `annotation-002`.

## Predict, retrain và rollback

Ví dụ sau dùng winner Interval đã tạo ở trên.

```bash
run=ml/artifacts/ait-base-ai-v1/interval-next
candidate=$("$py" -c 'import json,sys; print(json.load(open(sys.argv[1]))["winner"])' "$run/selection.json")
bundle="$run/$candidate"
"$py" -B -m siem_ml.cli predict-file "$bundle" \
  --input /path/to/your/alerts.json \
  --out "$work/predictions-next.jsonl" --trust-local-artifact

"$py" -B -m siem_ml.cli retrain --cache "$cache" --plan "$plan" --policy interval \
  --pilot "$work/pilot-interval-next.json" --parent "$bundle" --run-id interval-retrain-next --execute-training

"$py" -B -m siem_ml.cli compare "$bundle" "ml/artifacts/ait-base-ai-v1/interval-retrain-next/<candidate>"
"$py" -B -m siem_ml.cli promote "ait-base-ai-v1/interval-next/$candidate" --approve-benchmark
"$py" -B -m siem_ml.cli rollback --approve-benchmark
```

Thay `/path/to/your/alerts.json` bằng file Wazuh JSONL của bạn. Thay `<candidate>` bằng winner từ `selection.json` của run retrain. Hai lần promote đã xác nhận tạo active và previous pointer để rollback. Pointer thuộc benchmark nội bộ, không ghi Wazuh Indexer. Lệnh compare yêu cầu cùng dataset, split, target và thứ tự taxonomy. Artifact chỉ deserialize khi checksum, dependency versions và cờ trust khớp. Test release chỉ mở một lần cho winner đã freeze.

## Mở rộng

- Đăng ký extractor có định nghĩa, kiểu, đơn vị và nguồn tại `features.register_feature`. Thêm tên vào set trong `configs/features.json`, tăng version hợp đồng, tạo cache mới và retrain.
- Đăng ký dataset loader và verifier ở `datasets.register_loader`. Đăng ký mô hình ở `estimators.register_estimator`. Hai registry đi qua cấu hình active, không cần sửa vòng lặp fit để thêm candidate.
- Tạo taxonomy version mới trong `configs/training.json` khi thay đổi mapping. Plan đóng băng dataset, source code, split, label policy và sample bằng checksum. Mọi thay đổi contract cần dry-run và pilot mới.
- Cấu hình `history` áp cho cả quá trình trích xuất và inference. History đọc record đến trước trong partition, tính feature trước insert, xử lý timestamp bằng nhau theo thứ tự dòng và đánh dấu late là cold. AIT dùng giờ gốc làm giờ replay giả định. Local dùng Wazuh manager timestamp làm đại diện thời điểm khả dụng trong bản replay. Hai clock chưa được xác nhận tương đương ở đầu vào live.

Model output chứa điểm có điều kiện trên taxonomy của run. Benchmark Interval dùng nhãn thời gian yếu. Benchmark Annotation chỉ bao gồm alert có annotation dương. Các kết quả chưa xác minh khả năng phát hiện tấn công hoặc phân loại alert trên môi trường production. Run local chỉ đo compatibility và hiệu năng inference. Dữ liệu gốc và `ml/artifacts/` nằm ngoài Git.

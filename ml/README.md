# Base AI V1 và V2

**V1 Behavior Classification** xử lý Wazuh native và Suricata EVE theo taxonomy Interval/Annotation. Cấu hình huấn luyện V1 hiện dùng AIT-ADS. Source UNSW cũ nằm trong `ml/history/unsw-v1/`. [Tổng kết V1](reports/BASE_AI_V1_CONSOLIDATED_EVALUATION_REPORT.md)

- **Interval** dự đoán nhóm phase có nhãn thời gian, trong tập alert thuộc một phase được hỗ trợ.
- **Annotation** dự đoán loại annotation dương trên tập con có annotation upstream khớp theo thứ tự. Target này dùng taxonomy và artifact riêng.
- `unknown` nghĩa là model abstain theo ngưỡng chọn trên validation. `unsupported` nghĩa là adapter không xử lý được input. `scored_with_unknown_categories` vẫn có kết quả với các category chưa có trong vocabulary train. `duplicate` biểu thị event canonical đã gặp trong bộ đệm dedup offline.

**V2 Anomaly Detection** dùng Isolation Forest và ECDF. H-G2 Pooled chỉ chấm các family Host Access và File Integrity đủ điều kiện trong scope cấu hình. Host đang ở `EXPERIMENTAL_SHADOW_MODE`. Live coverage đo tỷ lệ có điểm. Ba biến thể qua technical gate có Precision@10 và nDCG@10 bằng 0 trên đánh giá AI-assisted. Official human ranking gate chưa được thông qua. Network vẫn experimental và chưa được kiểm live. [Tổng kết V2](reports/BASE_AI_V2_CONSOLIDATED_FINAL_REPORT.md)

## Cài đặt

Dùng Linux/WSL và Python 3.12.3 để khớp runtime frozen. Cần Git, Python có `venv` (trên Ubuntu cài `python3.12-venv` nếu thiếu `ensurepip`) và `unzip` để chuẩn bị dữ liệu V1. Chạy từ root checkout `soc-detection-lab/`. [Lệnh clone](../README.md#bắt-đầu-trên-máy-mới)

```bash
python3.12 --version
python3.12 -m venv .venv
.venv/bin/python -m pip install -r ml/requirements.txt
.venv/bin/python -m pip check
```

| Mục tiêu | Input cần có |
| --- | --- |
| Train/evaluate V1 Interval và Annotation | AIT-ADS v1 từ Zenodo và ZIP annotation từ revision đã pin. |
| Train/evaluate pilot V2 DNS Context và Context+History | AIT-ADS v1 và ba ZIP AIT-LDS v2.1 công khai. |
| Tái lập các thí nghiệm V2 Manager Generalized, Network remediation | Fit/calibration dựa trên public. Pipeline tái lập nguyên vẹn còn kiểm checkpoint, baseline và capture transfer của lab. |
| Train/evaluate V2 Local Host Adaptation | Acquisition Manager riêng tách Fit/Calibration/Evaluation, review map và checkpoint Generalized đã pin. Ranking cần thêm blind analyst review. |
| Chạy demo frozen | Bundle từ catalog và file input đúng schema. |

## Phục hồi và chạy inference offline

Lấy gói runtime đã kiểm qua kênh nội bộ, đối chiếu SHA-256, phục hồi bundle V1 vào `ml/artifacts/` và run V2 vào `../datasets/local-adaptation/prepared/`. Gói đi cùng source branch đã kiểm. Chỉ nạp Joblib từ bundle có provenance và checksum đúng. Để chạy dưới đây, đặt file Wazuh Manager JSONL được phép dùng ở `.local/alerts.jsonl`. Dùng đường dẫn output mới cho mỗi lần chạy V1. Demo inference dùng bundle frozen. [Model Artifact Catalog](../MODEL_ARTIFACT_CATALOG.md)

```bash
umask 077
mkdir -p .local
py=.venv/bin/python
input=.local/alerts.jsonl
export PYTHONPATH=ml/src
"$py" -B ml/experiments/v1_improvement/local_shadow.py \
  --bundle ml/artifacts/v1-improvement/semantic-002/annotation/bundles/D_extra_trees \
  --input "$input" --out .local/annotation-semantic.jsonl --trust-local-artifact
"$py" -B -m siem_ml.cli predict-file ml/artifacts/ait-base-ai-v1/interval-002/rule_aware \
  --input "$input" --out .local/interval.jsonl --trust-local-artifact
"$py" -B -m siem_ml.cli predict-file ml/artifacts/ait-base-ai-v1/annotation-002/random_forest \
  --input "$input" --out .local/annotation-frozen.jsonl --trust-local-artifact

export PYTHONPATH=ml/v2/src:ml/src
"$py" -B ml/v2/tools/local_host_shadow.py poll --file "$input" --start beginning \
  --work .local/v2-host --trust-model
"$py" -B ml/v2/tools/local_host_shadow.py status --work .local/v2-host
```

V2 `poll` đọc một batch. Với file lớn, gọi lại cùng lệnh và work directory cho đến khi `pending` về 0. Work directory chứa checkpoint và inference journal. Semantic Context nằm trong output riêng với anomaly/hybrid. Wazuh Severity giữ nguyên vai trò ưu tiên. [Kết quả live và giới hạn](reports/BASE_AI_V2_CONSOLIDATED_FINAL_REPORT.md)

## Chuẩn bị AIT-ADS cho V1 và V2

Tải `ait_ads.zip` và `labels.csv` từ bản AIT-ADS v1 trên Zenodo. Giải nén ZIP sao cho 16 file JSONL nằm ngay dưới `ait_ads/`. Tải thêm `alerts_csv.zip` ở revision đã pin của tác giả để chạy V1. Giải nén sao cho tám file `*_alerts.txt` nằm ngay dưới `alerts_csv/`. Giữ byte gốc, gồm line endings. Loader V1 kiểm 25 pin trước khi tạo cache. Khi đặt dữ liệu ở nơi khác, đổi biến `root` trong ví dụ V1 và truyền `--data-root` cho `prepare` và `dry-run`. [AIT-ADS v1](https://zenodo.org/records/8263181) · [ZIP annotation đã pin](https://raw.githubusercontent.com/ait-aecid/alert-data-set/ce927ddaeaa674f6909e1de676fa7dc293e393bd/alerts_csv/alerts_csv.zip)

```text
../datasets/public/AIT-ADS/
├── ait_ads/          # 16 file JSONL nguyên bản
├── labels.csv
└── alerts_csv/       # 8 tệp <scenario>_alerts.txt nguyên bản
../datasets/raw/     # Capture Wazuh của thành viên, dùng cho shadow replay
```

AIT Alert Data Set v1 do Max Landauer, Florian Skopik và Markus Wurzenberger công bố theo CC BY 4.0. Các TXT annotation khớp byte với các member trong ZIP tham chiếu của tác giả ở commit `ce927ddaeaa674f6909e1de676fa7dc293e393bd`, SHA-256 `2bf1a81527a3fe15d92079a7834c9d77c5305546e15569657d2097d6294825c3`. Registry `ml/configs/datasets.json` khóa SHA-256 của 25 tệp đầu vào. Giữ nguyên bytes của file khi chia sẻ, bao gồm line endings. [Dataset, Zenodo DOI 10.5281/zenodo.8263181](https://zenodo.org/records/8263181), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), [archive annotation đã ghim](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/alerts_csv/alerts_csv.zip).

Mỗi TXT dùng UTF-8, dấu phẩy và LF. Header chính xác là `time,name,ip,host,short,time_label,event_label`. Loader đọc theo scenario, đối chiếu thứ tự Wazuh rồi AMiner và từ chối thiếu file, khác hash, sai schema hoặc không khớp alert. Dấu `-` biểu thị thiếu annotation dương.

## Tái tạo artifact V1

Các đường dẫn `ml/artifacts/` trong báo cáo là kết quả local của lần chạy đã ghi nhận. Clone GitHub chỉ có source và báo cáo. Chạy các lệnh sau để tạo artifact mới tại máy của thành viên. Shadow replay là bước tùy chọn khi có capture Wazuh riêng.

```bash
(
set -euo pipefail
umask 077
export PYTHONPATH=ml/src
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
py=.venv/bin/python
root=../datasets/public/AIT-ADS
mkdir -p ml/artifacts/work
work=$(mktemp -d ml/artifacts/work/v1.XXXXXXXX)
cache="$work/cache"
plan="$work/plan"
run_suffix=${work##*/}

"$py" -B -m siem_ml.cli prepare --data-root "$root" --cache "$cache"
"$py" -B -m siem_ml.cli dry-run --data-root "$root" --cache "$cache" --out "$plan"

for policy in interval annotation; do
  pilot="$work/pilot-$policy.json"
  run_id="$policy-$run_suffix"
  "$py" -B -m siem_ml.cli pilot --cache "$cache" --plan "$plan" --policy "$policy" \
    --out "$pilot" --execute-training
  "$py" -B -m siem_ml.cli train --cache "$cache" --plan "$plan" --policy "$policy" \
    --pilot "$pilot" --run-id "$run_id" --execute-training
  run="ml/artifacts/ait-base-ai-v1/$run_id"
  candidate=$("$py" -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["winner"])' "$run/selection.json")
  bundle="$run/$candidate"
  "$py" -B -m siem_ml.cli validate-artifact "$bundle"
  "$py" -B -m siem_ml.cli evaluate "$run" --cache "$cache" --out "$run/test.json" \
    --release-test --trust-local-artifact
  "$py" -B -m siem_ml.cli verify-reload "$bundle" --cache "$cache" --out "$run/reload.json" \
    --trust-local-artifact
  printf '%s: %s\n' "$policy" "$bundle"
done
)
```

Để chấm Manager JSONL bằng model mới, đặt `bundle` theo một đường dẫn đã in, `input` là file alert được phép dùng và chọn output mới. Benchmark Interval dùng nhãn thời gian yếu. Benchmark Annotation chỉ gồm alert có annotation dương.

```bash
mkdir -p .local
PYTHONPATH=ml/src .venv/bin/python -B -m siem_ml.cli predict-file "$bundle" \
  --input "$input" --out .local/v1-trained-predictions.jsonl --trust-local-artifact
```

## Huấn luyện V2 DNS bằng dữ liệu công khai

Từ AIT-LDS v2.1, tải `russellmitchell_no-pcaps.zip` (Fit), `santos_no-pcaps.zip` (Calibration) và `fox_no-pcaps.zip` (Evaluation). Đặt nguyên ZIP vào `../datasets/public/AIT-LDS/archives/`. Utility đọc ZIP trực tiếp, kiểm MD5 chính thức và CRC, rồi ghi SHA-256 cho bước sau xác minh. Cần AIT-ADS ở layout trên để lấy `labels.csv` và Wazuh alert cùng testbed. Hai DNS bundle đã qua gate pilot. Những route khác có thể bị `BLOCKED` do thiếu support. [AIT-LDS v2.1, giấy phép CC BY-NC-SA 4.0](https://zenodo.org/records/19483937) · [Cấu hình pilot DNS](v2/config/public_pilot.json)

```bash
(
set -euo pipefail
umask 077
export PYTHONPATH=ml/v2/src:ml/src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
py=.venv/bin/python
ads=../datasets/public/AIT-ADS
lds=../datasets/public/AIT-LDS
mkdir -p ml/outputs
run=$(mktemp -d ml/outputs/public-v2.XXXXXXXX)
"$py" -B ml/v2/tools/audit_ait_lds.py --lds "$lds" --ads "$ads" --out "$run/audit"
"$py" -B -m siem_priority.pilot prepare --archives "$lds/archives" --audit "$run/audit" --output "$run/prepared"
"$py" -B ml/v2/tools/verify_raw_parity.py --prepared "$run/prepared" --archives "$lds/archives" --output "$run/parity.json"
"$py" -B -m siem_priority.pilot train --prepared "$run/prepared" --parity "$run/parity.json" --output "$run/models"
"$py" -B -m siem_priority.pilot evaluate --prepared "$run/prepared" --models "$run/models" \
  --archives "$lds/archives" --audit "$run/audit" --output "$run/evaluation" --trust-local-artifact
printf 'Run: %s\n' "$run"
)
```

`evaluation/metrics.json` ghi kết quả trên `fox`. Để inference trên một log dnsmasq riêng, đặt `run` theo thư mục đã in, `dns_log` theo đường dẫn file raw text và `collector_year` theo năm trong kỳ thu của nguồn log. Dùng một file output chưa tồn tại. [CLI offline V2](v2/src/siem_priority/multi_shadow.py)

```bash
PYTHONPATH=ml/v2/src:ml/src .venv/bin/python -B -m siem_priority.multi_shadow raw-replay \
  --source "$dns_log" --output "$run/dns-scores.jsonl" \
  --bundle "$run/models/dnsmasq_raw_query/context" --observer dns-replay \
  --year "$collector_year" --trust-local-artifact
```

**Generalized Host/Network.** Các nghiên cứu này dùng AIT-ADS cho fit/calibration, và cần checkpoint cùng capture riêng để lặp lại transfer evaluation. [Catalog evidence](../MODEL_ARTIFACT_CATALOG.md#evidence)

## Chuẩn bị và huấn luyện V2 Host Adaptation local

Dùng bản sao `alerts.json` của Wazuh Manager từ lab bạn vận hành. Thu riêng Fit, Calibration và Evaluation với observer/ruleset đã ghi nhận. Collector công bố acquisition theo schema, và workload runner ghi run, timeline, status và receipt. Giữ các file nguồn và phê duyệt trong kho riêng. [Collector](v2/src/siem_priority/local_collection.py) · [Workload runner](v2/tools/lab_workload_runner.py) · [Schema acquisition](v2/config/local_acquisition_schema.json)

Phục hồi checkpoint Generalized vào `ml/outputs/base-ai-v2/generalized-20261209/`. Đặt `root` theo dataset chứa `acquisitions/`, `manifests/` và `prepared/`. Review map là JSON keyed theo acquisition ID. Mỗi entry cần split, reviewer, thời điểm review, evidence, independence group và SHA-256 của protocol, acquisition manifest, workload frame và Agent config. Xác nhận độc lập, contamination và vai trò routine hoặc held-out theo evidence. Ghi phê duyệt trước khi chạy `experiment`. Protocol giới hạn observer đã pin, nên observer khác cần hồ sơ thí nghiệm riêng. [Cấu hình adaptation](v2/config/single_host_adaptation.json) · [Kiểm admission](v2/tools/single_host_adaptation.py) · [Catalog evidence](../MODEL_ARTIFACT_CATALOG.md#evidence)

```bash
(
set -euo pipefail
umask 077
export PYTHONPATH=ml/v2/src:ml/src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
py=.venv/bin/python
root=../datasets/local-adaptation
review="$root/manifests/single-host-reviews.json"
mkdir -p "$root/prepared"
run="$root/prepared/repro-$(date -u +%Y%m%dT%H%M%S%NZ)"
tool=ml/v2/tools/single_host_adaptation.py
"$py" -B "$tool" preflight --root "$root" --reviews "$review" --output "$run-preflight.json"
"$py" -B -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["status"]=="READY" and not d["rejected"] else 1)' "$run-preflight.json"
"$py" -B "$tool" experiment --root "$root" --reviews "$review" --output "$run"
printf 'Run: %s\n' "$run"
)
```

Run mới lưu forest, ECDF, admission, inventory, rankings và review cohort. Chỉ sau khi analyst hoàn tất blind review, đặt `run` theo đường dẫn đã in và `analyst_review` theo file JSON đã khóa. [Công cụ chốt blind review](v2/tools/single_host_analyst_review.py)

```bash
PYTHONPATH=ml/v2/src:ml/src .venv/bin/python -B ml/v2/tools/single_host_adaptation.py evaluate \
  --rankings "$run/rankings.json" --analyst-review "$analyst_review" --output "$run-evaluation.json"
```

Adapter Host demo ở trên trỏ tới **run frozen** của Agent 001. Dùng `local_host_shadow_benchmark.py offline` để kiểm bundle và ingestion frozen. Candidate tự huấn luyện cần cấu hình inference riêng với hash tương ứng. [Công cụ replay Host](v2/tools/local_host_shadow_benchmark.py)

## Kiểm thử và đường dẫn theo máy

Các test sau chạy từ clone sạch, với dependencies đã cài. Full V2 test suite còn có test cần bundle frozen và capture/manifest riêng. Khi đã phục hồi đủ, chạy `PYTHONPATH=ml/v2/src:ml/src .venv/bin/python -B -m unittest discover -s ml/v2/tests -v`. [Catalog phục hồi bundle và evidence](../MODEL_ARTIFACT_CATALOG.md)

```bash
PYTHONPATH=ml/src .venv/bin/python -B -m unittest discover -s ml/tests -v
PYTHONPATH=ml/src .venv/bin/python -B -m unittest discover -s ml/experiments/v1_improvement -p test_semantic.py -v
PYTHONPATH=ml/v2/src:ml/src .venv/bin/python -B -m unittest discover -s ml/v2/tests -p test_host_semantic_prototype.py -v
```

| Khi đổi máy | Giá trị cần đặt theo máy |
| --- | --- |
| Download/huấn luyện public | `root` hoặc `ads`, `lds` theo nơi giải nén AIT. Dùng thư mục output/cache mới. |
| Inference offline | `input`, `dns_log`, `collector_year` và thư mục output/work. Đặt dữ liệu và kết quả trong cây đã ignore. |
| Phục hồi frozen | Tên checkout `soc-detection-lab/`, cây sibling `datasets/` và vị trí archive `dist` trong lệnh catalog. Các đường dẫn pin tính theo layout này. |
| Chạy runbook thu thập riêng | Đổi SSH destination, receiver path, dataset root, tên container và nguồn log cho lab của bạn. Các giá trị workstation trong báo cáo mô tả run đã ghi nhận. Giữ nguyên source/config frozen để kiểm checksum. |

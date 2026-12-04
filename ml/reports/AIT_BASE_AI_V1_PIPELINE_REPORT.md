# AIT Base AI V1 · Báo cáo pipeline

> Các đường dẫn `ml/artifacts/` bên dưới là đường dẫn local của lần chạy đã báo cáo. Git chỉ lưu source và báo cáo. Dùng [hướng dẫn tái tạo artifact](../README.md#tái-tạo-artifact-v1) sau khi nhận dataset qua kênh chia sẻ của nhóm.

Bản triển khai thử nghiệm offline ngày 04/12/2026. AIT-ADS là dataset public duy nhất của cấu hình active. Báo cáo dùng **VERIFIED** cho số liệu đã đo, **INFERRED** cho nhận định dựa trên kết quả và **UNKNOWN** cho phần chưa xác minh.

## 1. Migration và các tệp thay đổi

| Khu vực | Thay đổi |
| --- | --- |
| ml/src/siem_ml/alerts.py | Canonical alert, clock, định danh và causal history có giới hạn |
| ml/src/siem_ml/datasets.py | Dataset registry, streaming JSONL, interval/annotation alignment, dedup và cache nhị phân |
| ml/src/siem_ml/features.py và preprocessing.py | Feature registry/hợp đồng versioned, missing policy theo kiểu, sparse train-only |
| ml/src/siem_ml/splitting.py, training.py và evaluation.py | Scenario split, support gate, sampling, pilot, fit tuần tự và metrics |
| ml/src/siem_ml/artifacts.py và benchmark.py | Bundle có checksum, selection freeze, test release, reload, comparison và pointer rollback |
| ml/src/siem_ml/prediction.py, cli.py và common.py | Adapter replay offline, output theo target và CLI với các gate thực thi |
| ml/configs/{datasets,features,training}.json | Một cấu hình AIT với hai label policies riêng |
| ml/tests/test_pipeline.py và ml/README.md | Unit tests active và lệnh thực tế |
| ml/history/unsw-v1/ | Snapshot source, configs, tests và README cũ để lưu lịch sử |

Dùng lại estimator factory, sparse encoder/scaler, các hàm checksum, cấu trúc CLI và cơ chế khóa/atomic publish. Các công thức UNSW nằm trong bản lịch sử. Dữ liệu nguồn, báo cáo cũ và cấu hình SIEM giữ nguyên.

## 2. Preflight và provenance

**VERIFIED.** 17 tệp khớp SHA-256 trong audit, gồm 16 JSONL và `labels.csv`. ZIP dùng từ `/tmp/ait-audit-siem/official-summary.zip`, SHA-256 `2bf1a81527a3fe15d92079a7834c9d77c5305546e15569657d2097d6294825c3`. Upstream ghim commit `ce927ddaeaa674f6909e1de676fa7dc293e393bd`, giấy phép CC BY 4.0. [Kiểm toán AIT-ADS](../../AIT_ADS_AUDIT.md).

| Nguồn | Input | Model cohort đã dedup | Canonical duplicate | Annotation dương trước lọc |
| --- | --- | --- | --- | --- |
| native | 1,986,905 | 1,985,958 | 947 | 1,698,024 |
| suricata_eve | 306,635 | 306,635 | 0 | 73,112 |
| suricata_fast | 306,723 | 0 | 0 | 0 |
| aminer | 55,558 | 0 | 0 | 46,114 |

Đối chiếu 2,655,821 hàng archive theo thứ tự Wazuh rồi AMiner, kiểm timestamp giây, tên alert, observer, scenario và ordinal trước khi loại nguồn. Nguồn được suy từ thứ tự Wazuh/AMiner và tên alert. Có 1,817,250 annotation dương, 381,458 khóa đối chiếu phân biệt và 2,274,363 hàng dư trên các khóa lặp. Kiểm thấy 0 khóa xung đột. Các khóa theo giây dùng kiểm alignment. Lineage giữ scenario, tên file/member, ordinal và checksum. Audit trên cùng bộ file đã ghép 306.635 EVE với fast và còn 88 fast chưa ghép. Base cohort giữ EVE có cấu trúc và Wazuh native. AMiner và fast nằm ngoài model rows.

## 3. Clock, dedup và feature contract

Nguồn AIT dùng clock gốc, ưu tiên data timestamp rồi predecoder/full_log. Clock này là đại diện thời điểm khả dụng trong replay theo file order. Local dùng manager timestamp để xác định lúc khả dụng và giữ event time EVE riêng nếu có. Giữ bản canonical đầu tiên theo fingerprint trong scenario. Một fingerprint gồm payload EVE hoặc log native kèm observer, clock và location. Event khác nhau vẫn được giữ dù chung template.

History dùng 60/300s, TTL 300 giây, tối đa 256 khóa và 12000 record/khóa. Tính trên toàn luồng canonical trước sampling và chọn target. Đã ghi 0 late event, 9,441 cold starts, 9,433 lượt TTL eviction và 1,624,173 lần chạm history cap. Late nhận history cold và không insert. Record đồng timestamp thấy các alert đứng trước theo ordinal. Reset state khi chuyển scenario hoặc capture.

| Feature set | Trường |
| --- | --- |
| context | Source, protocol, destination-port bucket, app protocol, HTTP method/status, cờ tuple/HTTP/DNS |
| rule_only | Wazuh rule ID/level/group family và Suricata SID/severity |
| rule_aware | Context cộng rule-only |
| context_behavior | Context cộng rolling counts, distinct families, gap, burst, endpoint diversity và cold flag |
| rule_aware_behavior | Rule-aware cộng lịch sử |

Giá trị missing categorical, not-applicable và neo numeric −1 tách riêng. Zero thật được giữ. Numeric không âm dùng log1p. One-hot sparse giới hạn 128 category đầu ra mỗi cột. Từ điển code trong cache chỉ lưu giá trị thuận nghịch. Encoder/scaler chỉ fit trên các giá trị đã giải mã của train. MITRE, decoder family và auth failure cần thêm parity. Scenario, absolute time, raw IP/host, full_log, labels và membership chỉ phục vụ metadata, state hoặc kiểm toán.

## 4. Split và sampling

| Partition | Scenario |
| --- | --- |
| test | santos, wilson |
| train | fox, russellmitchell, shaw, wardbeck, wheeler |
| validation | harrison |

Sau dedup có 0 khóa canonical trùng giữa các scenario. train ↔ test có 42/53 template chung/hợp, train ↔ validation có 37/47 template chung/hợp, validation ↔ test có 38/49 template chung/hợp. Validation/test giữ nguyên các hàng canonical thuộc taxonomy. Test labels chỉ mở để kiểm support trước freeze và chấm test sau khi selection đã khóa. Sampling seed 1729 chỉ áp lên train, cấp mẫu lần lượt theo lớp, rồi theo scenario, episode, template chứa source và cửa sổ 15 phút.

### Interval

Trạng thái dry-run **ready**.

Taxonomy `ait-interval-phase-v1` gồm 6 lớp. Ngoài taxonomy gồm service_stop.

| Lớp | Train canonical / scenario | Pilot | Base | Validation / scenario | Test / scenario |
| --- | --- | --- | --- | --- | --- |
| network_service_recon | 941 / 5 | 941 | 941 | 623 / 1 | 340 / 2 |
| web_recon | 848,350 / 5 | 8,232 | 28,232 | 415,922 / 1 | 435,070 / 2 |
| credential_activity | 1,382 / 4 | 1,382 | 1,382 | 800 / 1 | 1,464 / 2 |
| web_access_execution | 38 / 4 | 38 | 38 | 34 / 1 | 47 / 2 |
| privilege_change | 65 / 5 | 65 | 65 | 43 / 1 | 44 / 2 |
| exfiltration_window | 1,342 / 5 | 1,342 | 1,342 | 2,301 / 1 | 2,666 / 2 |

Support theo scenario/episode/template và chỉ số được lấy mẫu `ml/artifacts/work/dry-run-v2/interval.json`

### Annotation

Trạng thái dry-run **ready**.

Taxonomy `ait-event-annotation-v1` gồm 4 lớp. Ngoài taxonomy gồm -, attacker_change_user, dnsteal, online_cracking.

| Lớp | Train canonical / scenario | Pilot | Base | Validation / scenario | Test / scenario |
| --- | --- | --- | --- | --- | --- |
| dirb | 831,874 / 5 | 5,908 | 15,908 | 410,575 / 1 | 428,167 / 2 |
| wpscan | 16,012 / 5 | 5,907 | 15,907 | 4,815 / 1 | 6,448 / 2 |
| service_scan | 153 / 4 | 153 | 153 | 26 / 1 | 79 / 2 |
| escalated_sudo_command | 32 / 5 | 32 | 32 | 10 / 1 | 14 / 2 |

Support theo scenario/episode/template và chỉ số được lấy mẫu `ml/artifacts/work/dry-run-v2/annotation.json`

## 5. Verification và tài nguyên

Unit tests active đạt 16/16, gồm regression giữ thứ tự lớp khi đọc lại JSON. Unit tests lịch sử đạt 9/9. Đã kiểm source, clock, interval boundary, annotation conflict, history, split isolation, sampling, registry extension, checksum và rollback. Dry-run chạy trên fixture thực tế với tripwire khóa fit của estimator và encoder. Local schema replay đọc 934 alert trong 20 capture raw, 0 alert được chấm.

| Bước | Wall time | Peak RSS |
| --- | --- | --- |
| Chuẩn bị cache streaming | 8:45.68 | 0.0 MiB |
| Dry-run xác minh cache và inventory | 17.23 s | 123.1 MiB |
| Dry-run support và sampling | 14.38 s | 211.5 MiB |

Máy có 4 vCPU. MemAvailable trước xác minh cache 3985 MiB. Swap đang dùng 520 MiB. Monitoring kiểm RSS, RAM, swap và dung lượng trống. Một process fit và một thread. Cache chỉ lưu feature dẫn xuất dạng fixed-width, đọc qua memmap/batch.

## 6. Tái lập và mở rộng

Lệnh CLI `schema-replay`, `dry-run`, `pilot`, `train`, `evaluate`, `verify-reload` và `shadow-replay` ở [README](../README.md). Feature registry, dataset adapter registry và model factory có test mở rộng. Cấu hình taxonomy/feature mới tạo plan mới, pilot mới và bundle riêng.

Manifest cache/provenance `ml/artifacts/work/ait-cache-v1/manifest.json`, Kết quả dry-run `ml/artifacts/work/dry-run-v2/dry_run.json`, Local adapter replay `ml/artifacts/work/schema-replay.json`, Nhật ký thực thi `ml/artifacts/work/run-v2.log`.

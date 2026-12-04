# Kiểm toán dữ liệu SIEM

Ngày kiểm toán 04/12/2026, giờ Việt Nam. Repository `soc-detection-lab`, commit nguồn `fc83ff88f0b8ca26d963dc81a8ca66a43987ab14`. Đường dẫn `../datasets/` tính từ gốc repository. Khoảng thời gian tổng hợp trong bảng dùng UTC, ví dụ log giữ offset gốc.

- **VERIFIED** — đã đọc hoặc đo từ tệp, mã nguồn hay môi trường cục bộ.
- **ESTIMATED** — có giả định, phép tính hoặc lấy mẫu được nêu.
- **INFERRED** — diễn giải hoặc thiết kế đề xuất dựa trên bằng chứng.
- **UNKNOWN** — thiếu bằng chứng để xác nhận.

## 1. Executive Summary

**CONDITIONAL GO** cho pilot **xếp ưu tiên alert Wazuh đã phát**, nếu có nhãn analyst độc lập và replay từ nguồn sẽ triển khai. **NO-GO** với dataset hiện tại cho việc huấn luyện rồi công bố một detector attack/benign, mô hình bốn kỹ thuật triển khai thực tế, hoặc anomaly detection có đánh giá FPR. Fallback trong 5 ngày là replay và đo coverage, giữ rule/severity hiện tại làm baseline, xuất quyết định đọc riêng.

1. **VERIFIED** 20 episode, bốn `scenario` mỗi lớp 5, tất cả `kind=attack`. Không có benign hoặc nhãn event/alert được xác minh.
2. **VERIFIED** Raw có 126,678 EVE và 934 Wazuh alert. Snapshot EVE là chuỗi bản sao tích lũy; đếm 3,596,155 record vật lý sẽ lặp lịch sử. Wazuh alert còn bọc EVE, tạo trùng đa nguồn.
3. **VERIFIED** Contract EVE flow 6 field đạt 125,628/125,628 trên raw flow. Triage 3 field đạt 934/934 trên raw Wazuh alert. Đây là coverage archive; index và schema live mới UNKNOWN.
4. **VERIFIED** R102 có 124,004 EVE quá lệch quy mô; R105 mang placeholder `THAY_COLLECT_END`. Split dry run 11/4/4 thiếu alert scan trong validation và mọi run đến từ một ngày lab.
5. **VERIFIED/INFERRED** Một worker streaming đủ để khảo sát. Mô hình nhỏ có chi phí matrix thấp; các blocker ra quyết định là nhãn độc lập, nhóm đủ đa dạng và replay theo nguồn thật.

## 2. Environment & Resource Budget

| Hạng mục | VERIFIED / ngân sách |
|---|---|
| OS, kernel | Ubuntu 24.04.5 LTS, `7.0.0-44-generic` |
| CPU | 4 vCPU logic Intel Core i7-8850H 2,60 GHz nhìn thấy trong môi trường |
| Bộ nhớ ban đầu | 6 158 680 064 B tổng (5,74 GiB), 3 480 088 576 B khả dụng (3,24 GiB), 4 294 963 200 B swap tổng, 692 224 B đang dùng |
| Đĩa | 4 142 174 208 B trống (3,86 GiB) tại workspace và `/tmp`, cùng filesystem `/dev/sda2` |
| Python và thư viện | Python 3.12.3, GCC 13.3.0. Chỉ stdlib. Không thấy NumPy, pandas, SciPy, scikit-learn, orjson, ijson, PyArrow qua `importlib.metadata` của interpreter này |
| Audit | Một worker cho mỗi lệnh chính, tối đa hai tiến trình audit khi kiểm tra độc lập. Soft cap script chính 600 MiB, dưới 25% MemAvailable ban đầu (~830 MiB). Theo dõi RSS theo tệp và mỗi 50.000 dòng snapshot được parse. Cgroup CPU/RAM ở đường dẫn root đã thử không cung cấp `cpu.max`/`memory.max` |
| Đích triển khai | RAM/CPU rảnh trên host inference thực tế UNKNOWN. Ngân sách đề xuất ở mục 12 |

## 3. Repository & Dataset Inventory

**VERIFIED** từ `README.md`, `.gitignore:20`, `docs/architecture.md`, `scripts/README.md`, `scripts/filter_run.py`, `suricata/local.rules`, `wazuh/ossec.conf.snippet` và `wazuh/rules/local_rules.xml`. Dataset là thư mục cùng cấp với repo. `.gitignore` có mẫu raw/snapshots/processed. Workspace không có feature table, official split, tệp PCAP, archive nén, Parquet, nhãn analyst hoặc export SIEM live mới trong phạm vi đã kiểm tra. Không tìm thấy dấu hiệu pointer LFS trong các tệp văn bản được truy vấn. Binary Git LFS không có sẵn qua `git lfs`.

**VERIFIED.** Inventories bên dưới tính bytes logic từng tệp, không cộng overhead filesystem. SHA-256 rút gọn 12 ký tự để tra chéo; script ở mục 17 xuất hash đầy đủ. Tên thư mục đầy đủ là group key vật lý. `records` đếm JSON object hợp lệ, data row CSV, hoặc mục checksum. Khoảng thời gian là timestamp nhỏ nhất/lớn nhất, chuẩn UTC.

### raw — 100 tệp, 91,187,422 B

| Path | Format | Bytes | Records | Source | Time range UTC | Status / SHA-256 prefix |
| --- | --- | --- | --- | --- | --- | --- |
| `../datasets/raw/R101_scan_20261119T024745Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `52ea07071cde` |
| `../datasets/raw/R101_scan_20261119T024745Z/alerts.json` | JSONL | 1,984 | 1 | Wazuh manager | 2026-11-19T02:48:12.953000+00:00 → 2026-11-19T02:48:12.953000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `11f9128f9b05` |
| `../datasets/raw/R101_scan_20261119T024745Z/eve.json` | JSONL | 854,841 | 1,045 | Suricata EVE | 2026-11-19T02:47:47.726928+00:00 → 2026-11-19T02:50:03.741825+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=14, flow=12, ssh=12, stats=3, `726403f36de4` |
| `../datasets/raw/R101_scan_20261119T024745Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T02:47:45Z → 2026-11-19T02:48:13Z | checksum OK, 9 cột, `7a0868daea67` |
| `../datasets/raw/R101_scan_20261119T024745Z/run.json` | JSON | 421 | 1 | Metadata lab | 2026-11-19T02:47:45Z → 2026-11-19T02:48:13Z (collect 2026-11-19T02:50:06Z) | checksum OK, 10 cột, `804003944028` |
| `../datasets/raw/R102_scan_20261119T030144Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `c93910d600c2` |
| `../datasets/raw/R102_scan_20261119T030144Z/alerts.json` | JSONL | 139,549 | 70 | Wazuh manager | 2026-11-19T03:01:46.225000+00:00 → 2026-11-19T03:13:16.158000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `e428acda60d7` |
| `../datasets/raw/R102_scan_20261119T030144Z/eve.json` | JSONL | 82,903,785 | 124,004 | Suricata EVE | 2026-11-19T03:01:44.256218+00:00 → 2026-11-19T03:14:27.894320+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=14, flow=12, mdns=12, stats=3, `9cdd5370bbbc` |
| `../datasets/raw/R102_scan_20261119T030144Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T02:59:26Z → 2026-11-19T03:10:22Z | checksum OK, 9 cột, `8f8acb72be1c` |
| `../datasets/raw/R102_scan_20261119T030144Z/run.json` | JSON | 396 | 1 | Metadata lab | 2026-11-19T02:59:26Z → 2026-11-19T03:10:22Z (collect 2026-11-19T03:11:30Z) | checksum OK, 10 cột, `1d004a56d45a` |
| `../datasets/raw/R103_scan_20261119T031957Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `7572c99834ed` |
| `../datasets/raw/R103_scan_20261119T031957Z/alerts.json` | JSONL | 0 | 0 | Wazuh manager | — | checksum OK, `e3b0c44298fc` |
| `../datasets/raw/R103_scan_20261119T031957Z/eve.json` | JSONL | 153,269 | 20 | Suricata EVE | 2026-11-19T03:20:03.943703+00:00 → 2026-11-19T03:21:55.963391+00:00 | checksum OK, cột cấp đầu ở record đại diện: flow=12, stats=3, `168013822361` |
| `../datasets/raw/R103_scan_20261119T031957Z/ground_truth.csv` | CSV | 215 | 1 | Metadata lab | 2026-11-19T03:19:57Z → 2026-11-19T03:25:00Z | checksum OK, 9 cột, `66157bb9e37d` |
| `../datasets/raw/R103_scan_20261119T031957Z/run.json` | JSON | 436 | 1 | Metadata lab | 2026-11-19T03:19:57Z → 2026-11-19T03:25:00Z (collect 2026-11-19T03:26:30Z) | checksum OK, 10 cột, `3b606e0a7fe7` |
| `../datasets/raw/R104_scan_20261119T032606Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `f49dee86bd5c` |
| `../datasets/raw/R104_scan_20261119T032606Z/alerts.json` | JSONL | 1,422 | 1 | Wazuh manager | 2026-11-19T03:26:46.101000+00:00 → 2026-11-19T03:26:46.101000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=8, `b16389e46180` |
| `../datasets/raw/R104_scan_20261119T032606Z/eve.json` | JSONL | 569,213 | 683 | Suricata EVE | 2026-11-19T03:26:11.998571+00:00 → 2026-11-19T03:29:16.024577+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=15, anomaly=13, dns=12, flow=14, mdns=12, snmp=12, stats=3, tftp=12, `d5fd41c1ff15` |
| `../datasets/raw/R104_scan_20261119T032606Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T03:26:06Z → 2026-11-19T03:30:00Z | checksum OK, 9 cột, `ecdcdacca7ff` |
| `../datasets/raw/R104_scan_20261119T032606Z/run.json` | JSON | 400 | 1 | Metadata lab | 2026-11-19T03:26:06Z → 2026-11-19T03:30:00Z (collect 2026-11-19T03:31:30Z) | checksum OK, 10 cột, `c59aceb7e8d1` |
| `../datasets/raw/R105_scan_20261119T033143Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `7ba92b3ab9be` |
| `../datasets/raw/R105_scan_20261119T033143Z/alerts.json` | JSONL | 8,060 | 5 | Wazuh manager | 2026-11-19T03:32:03.779000+00:00 → 2026-11-19T03:32:04.432000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `a81d94c72f3d` |
| `../datasets/raw/R105_scan_20261119T033143Z/eve.json` | JSONL | 134,943 | 52 | Suricata EVE | 2026-11-19T03:31:48.044361+00:00 → 2026-11-19T03:33:08.056368+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=14, flow=12, ssh=12, stats=3, `f4f526cc2217` |
| `../datasets/raw/R105_scan_20261119T033143Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T03:31:59Z → 2026-11-19T03:32:04Z | checksum OK, 9 cột, `c0b43666ef33` |
| `../datasets/raw/R105_scan_20261119T033143Z/run.json` | JSON | 338 | 1 | Metadata lab | 2026-11-19T03:31:59Z → 2026-11-19T03:32:04Z (collect THAY_COLLECT_END) | checksum OK, 10 cột, lỗi collect end, `dff25c83e98e` |
| `../datasets/raw/R201_brute_20261119T045634Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `31b74ee5c580` |
| `../datasets/raw/R201_brute_20261119T045634Z/alerts.json` | JSONL | 69,212 | 60 | Wazuh manager | 2026-11-19T04:56:47.544000+00:00 → 2026-11-19T04:57:09.618000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/sshd=10, `989c66d14643` |
| `../datasets/raw/R201_brute_20261119T045634Z/eve.json` | JSONL | 207,051 | 31 | Suricata EVE | 2026-11-19T04:56:36.718654+00:00 → 2026-11-19T04:59:08.735333+00:00 | checksum OK, cột cấp đầu ở record đại diện: flow=13, ssh=12, stats=3, `cbdbabfc4def` |
| `../datasets/raw/R201_brute_20261119T045634Z/ground_truth.csv` | CSV | 207 | 1 | Metadata lab | 2026-11-19T04:56:51Z → 2026-11-19T04:57:08Z | checksum OK, 9 cột, `8bbc344087fa` |
| `../datasets/raw/R201_brute_20261119T045634Z/run.json` | JSON | 423 | 1 | Metadata lab | 2026-11-19T04:56:51Z → 2026-11-19T04:57:08Z (collect 2026-11-19T04:58:40Z) | checksum OK, 11 cột, `6f24118fc558` |
| `../datasets/raw/R202_brute_20261119T051551Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `12fb5c00a5b7` |
| `../datasets/raw/R202_brute_20261119T051551Z/alerts.json` | JSONL | 128,641 | 112 | Wazuh manager | 2026-11-19T05:16:26.760000+00:00 → 2026-11-19T05:16:54.795000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/sshd=10, `929087f75aa4` |
| `../datasets/raw/R202_brute_20261119T051551Z/eve.json` | JSONL | 231,680 | 41 | Suricata EVE | 2026-11-19T05:15:56.892634+00:00 → 2026-11-19T05:18:44.918419+00:00 | checksum OK, cột cấp đầu ở record đại diện: flow=13, ssh=12, stats=3, `b815b7f156cd` |
| `../datasets/raw/R202_brute_20261119T051551Z/ground_truth.csv` | CSV | 207 | 1 | Metadata lab | 2026-11-19T05:16:24Z → 2026-11-19T05:16:53Z | checksum OK, 9 cột, `efa4d1196a05` |
| `../datasets/raw/R202_brute_20261119T051551Z/run.json` | JSON | 421 | 1 | Metadata lab | 2026-11-19T05:16:24Z → 2026-11-19T05:16:53Z (collect 2026-11-19T05:18:30Z) | checksum OK, 11 cột, `960cc7756cba` |
| `../datasets/raw/R203_brute_20261119T052004Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `18afd0b1a2b4` |
| `../datasets/raw/R203_brute_20261119T052004Z/alerts.json` | JSONL | 270,923 | 236 | Wazuh manager | 2026-11-19T05:20:18.970000+00:00 → 2026-11-19T05:22:23.133000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/sshd=10, `ef9fc5754e69` |
| `../datasets/raw/R203_brute_20261119T052004Z/eve.json` | JSONL | 279,735 | 59 | Suricata EVE | 2026-11-19T05:20:04.932568+00:00 → 2026-11-19T05:23:24.953720+00:00 | checksum OK, cột cấp đầu ở record đại diện: flow=13, ssh=12, stats=3, `87f1e8b655f3` |
| `../datasets/raw/R203_brute_20261119T052004Z/ground_truth.csv` | CSV | 208 | 1 | Metadata lab | 2026-11-19T05:20:45Z → 2026-11-19T05:22:22Z | checksum OK, 9 cột, `c48a91ad53a9` |
| `../datasets/raw/R203_brute_20261119T052004Z/run.json` | JSON | 441 | 1 | Metadata lab | 2026-11-19T05:20:45Z → 2026-11-19T05:22:22Z (collect 2026-11-19T05:23:30Z) | checksum OK, 11 cột, `f9d4a259afd4` |
| `../datasets/raw/R204_brute_20261119T052618Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `cda8e0ee7a20` |
| `../datasets/raw/R204_brute_20261119T052618Z/alerts.json` | JSONL | 393,803 | 342 | Wazuh manager | 2026-11-19T05:26:57.420000+00:00 → 2026-11-19T05:28:25.517000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/sshd=10, `be9339f71318` |
| `../datasets/raw/R204_brute_20261119T052618Z/eve.json` | JSONL | 314,731 | 71 | Suricata EVE | 2026-11-19T05:26:20.975353+00:00 → 2026-11-19T05:30:05.012880+00:00 | checksum OK, cột cấp đầu ở record đại diện: flow=13, ssh=12, stats=3, `2f92e066532e` |
| `../datasets/raw/R204_brute_20261119T052618Z/ground_truth.csv` | CSV | 207 | 1 | Metadata lab | 2026-11-19T05:26:55Z → 2026-11-19T05:28:24Z | checksum OK, 9 cột, `1a4fa1325aec` |
| `../datasets/raw/R204_brute_20261119T052618Z/run.json` | JSON | 451 | 1 | Metadata lab | 2026-11-19T05:26:55Z → 2026-11-19T05:28:24Z (collect 2026-11-19T05:30:00Z) | checksum OK, 11 cột, `5d6fe00636b1` |
| `../datasets/raw/R205_brute_20261119T053203Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `4a72900c3f6f` |
| `../datasets/raw/R205_brute_20261119T053203Z/alerts.json` | JSONL | 42,941 | 38 | Wazuh manager | 2026-11-19T05:32:39.743000+00:00 → 2026-11-19T05:32:45.797000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/sshd=10, `b0730d34ad16` |
| `../datasets/raw/R205_brute_20261119T053203Z/eve.json` | JSONL | 206,330 | 30 | Suricata EVE | 2026-11-19T05:32:05.031706+00:00 → 2026-11-19T05:34:37.049353+00:00 | checksum OK, cột cấp đầu ở record đại diện: flow=13, ssh=12, stats=3, `2ca92a37c724` |
| `../datasets/raw/R205_brute_20261119T053203Z/ground_truth.csv` | CSV | 208 | 1 | Metadata lab | 2026-11-19T05:32:37Z → 2026-11-19T05:32:43Z | checksum OK, 9 cột, `3fa36e128dc6` |
| `../datasets/raw/R205_brute_20261119T053203Z/run.json` | JSON | 465 | 1 | Metadata lab | 2026-11-19T05:32:37Z → 2026-11-19T05:32:43Z (collect 2026-11-19T05:34:30Z) | checksum OK, 11 cột, `c03d104b7c02` |
| `../datasets/raw/R301_httpbeacon_20261119T072843Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `30fbf9bca793` |
| `../datasets/raw/R301_httpbeacon_20261119T072843Z/alerts.json` | JSONL | 22,854 | 8 | Wazuh manager | 2026-11-19T07:29:52.082000+00:00 → 2026-11-19T07:31:02.157000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `9b62faf13acf` |
| `../datasets/raw/R301_httpbeacon_20261119T072843Z/eve.json` | JSONL | 505,570 | 80 | Suricata EVE | 2026-11-19T07:28:45.221994+00:00 → 2026-11-19T07:35:01.278158+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, fileinfo=14, flow=13, http=13, stats=3, `1cd7fd302dfc` |
| `../datasets/raw/R301_httpbeacon_20261119T072843Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T07:28:43Z → 2026-11-19T07:30:54Z | checksum OK, 9 cột, `4b9f69afd1a0` |
| `../datasets/raw/R301_httpbeacon_20261119T072843Z/run.json` | JSON | 464 | 1 | Metadata lab | 2026-11-19T07:28:43Z → 2026-11-19T07:30:54Z (collect 2026-11-19T07:35:03Z) | checksum OK, 15 cột, `43cbea11c068` |
| `../datasets/raw/R302_httpbeacon_20261119T073856Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `90a18cb78f6b` |
| `../datasets/raw/R302_httpbeacon_20261119T073856Z/alerts.json` | JSONL | 19,999 | 7 | Wazuh manager | 2026-11-19T07:39:38.702000+00:00 → 2026-11-19T07:41:08.778000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `a966343afaa7` |
| `../datasets/raw/R302_httpbeacon_20261119T073856Z/eve.json` | JSONL | 292,393 | 56 | Suricata EVE | 2026-11-19T07:39:01.317355+00:00 → 2026-11-19T07:42:29.349549+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, fileinfo=14, flow=13, http=13, stats=3, `2138453fc46a` |
| `../datasets/raw/R302_httpbeacon_20261119T073856Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T07:38:56Z → 2026-11-19T07:41:05Z | checksum OK, 9 cột, `89679dc066d0` |
| `../datasets/raw/R302_httpbeacon_20261119T073856Z/run.json` | JSON | 465 | 1 | Metadata lab | 2026-11-19T07:38:56Z → 2026-11-19T07:41:05Z (collect 2026-11-19T07:42:35Z) | checksum OK, 15 cột, `d97081be7c3c` |
| `../datasets/raw/R303_httpbeacon_20261119T074523Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `5773972b88fe` |
| `../datasets/raw/R303_httpbeacon_20261119T074523Z/alerts.json` | JSONL | 20,002 | 7 | Wazuh manager | 2026-11-19T07:46:15.098000+00:00 → 2026-11-19T07:48:15.229000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `bcf028eecd4d` |
| `../datasets/raw/R303_httpbeacon_20261119T074523Z/eve.json` | JSONL | 342,111 | 60 | Suricata EVE | 2026-11-19T07:45:25.382102+00:00 → 2026-11-19T07:49:33.421321+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, fileinfo=14, flow=13, http=13, stats=3, `51d22dc1bd93` |
| `../datasets/raw/R303_httpbeacon_20261119T074523Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T07:45:23Z → 2026-11-19T07:48:13Z | checksum OK, 9 cột, `59d9a1d2114e` |
| `../datasets/raw/R303_httpbeacon_20261119T074523Z/run.json` | JSON | 465 | 1 | Metadata lab | 2026-11-19T07:45:23Z → 2026-11-19T07:48:13Z (collect 2026-11-19T07:49:38Z) | checksum OK, 15 cột, `62af26bb395e` |
| `../datasets/raw/R304_httpbeacon_20261119T075342Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `14e3ea1b484e` |
| `../datasets/raw/R304_httpbeacon_20261119T075342Z/alerts.json` | JSONL | 22,854 | 8 | Wazuh manager | 2026-11-19T07:54:27.612000+00:00 → 2026-11-19T07:55:35.670000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `74695fd5b2a6` |
| `../datasets/raw/R304_httpbeacon_20261119T075342Z/eve.json` | JSONL | 304,942 | 60 | Suricata EVE | 2026-11-19T07:53:49.449196+00:00 → 2026-11-19T07:57:25.465877+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, fileinfo=14, flow=13, http=13, stats=3, `2bf8601bdeb0` |
| `../datasets/raw/R304_httpbeacon_20261119T075342Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T07:53:42Z → 2026-11-19T07:55:30Z | checksum OK, 9 cột, `1a5325ecb144` |
| `../datasets/raw/R304_httpbeacon_20261119T075342Z/run.json` | JSON | 513 | 1 | Metadata lab | 2026-11-19T07:53:42Z → 2026-11-19T07:55:30Z (collect 2026-11-19T07:57:31Z) | checksum OK, 16 cột, `6eaa8675059a` |
| `../datasets/raw/R305_httpbeacon_20261119T080039Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `d38b7dbb10b2` |
| `../datasets/raw/R305_httpbeacon_20261119T080039Z/alerts.json` | JSONL | 19,999 | 7 | Wazuh manager | 2026-11-19T08:01:16.011000+00:00 → 2026-11-19T08:04:16.188000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `03ad76f69cfa` |
| `../datasets/raw/R305_httpbeacon_20261119T080039Z/eve.json` | JSONL | 442,484 | 70 | Suricata EVE | 2026-11-19T08:00:45.482566+00:00 → 2026-11-19T08:06:13.510666+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, fileinfo=14, flow=13, http=13, stats=3, `3bc5e7f50496` |
| `../datasets/raw/R305_httpbeacon_20261119T080039Z/ground_truth.csv` | CSV | 216 | 1 | Metadata lab | 2026-11-19T08:00:39Z → 2026-11-19T08:04:13Z | checksum OK, 9 cột, `cfc19bdf8686` |
| `../datasets/raw/R305_httpbeacon_20261119T080039Z/run.json` | JSON | 465 | 1 | Metadata lab | 2026-11-19T08:00:39Z → 2026-11-19T08:04:13Z (collect 2026-11-19T08:06:16Z) | checksum OK, 15 cột, `e45a360ebeda` |
| `../datasets/raw/R401_gapis_20261119T145104Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `805d82ca868d` |
| `../datasets/raw/R401_gapis_20261119T145104Z/alerts.json` | JSONL | 16,508 | 5 | Wazuh manager | 2026-11-19T14:51:44.425000+00:00 → 2026-11-19T14:53:10.468000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `07a6ee0dc991` |
| `../datasets/raw/R401_gapis_20261119T145104Z/eve.json` | JSONL | 318,379 | 50 | Suricata EVE | 2026-11-19T14:51:08.253414+00:00 → 2026-11-19T14:55:02.748821+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, flow=13, stats=3, tls=12, `b99d4d91df9d` |
| `../datasets/raw/R401_gapis_20261119T145104Z/ground_truth.csv` | CSV | 213 | 1 | Metadata lab | 2026-11-19T14:51:04Z → 2026-11-19T14:53:32Z | checksum OK, 9 cột, `bfae554d38ea` |
| `../datasets/raw/R401_gapis_20261119T145104Z/run.json` | JSON | 560 | 1 | Metadata lab | 2026-11-19T14:51:04Z → 2026-11-19T14:53:32Z (collect 2026-11-19T14:55:07Z) | checksum OK, 15 cột, `90a41080378a` |
| `../datasets/raw/R402_gapis_20261119T145703Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `4ade08f4bd6d` |
| `../datasets/raw/R402_gapis_20261119T145703Z/alerts.json` | JSONL | 33,156 | 10 | Wazuh manager | 2026-11-19T14:57:42.854000+00:00 → 2026-11-19T15:00:09.008000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `a82edb29006d` |
| `../datasets/raw/R402_gapis_20261119T145703Z/eve.json` | JSONL | 394,600 | 61 | Suricata EVE | 2026-11-19T14:57:10.762708+00:00 → 2026-11-19T15:01:58.793816+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, flow=13, stats=3, tls=12, `12f6ab524264` |
| `../datasets/raw/R402_gapis_20261119T145703Z/ground_truth.csv` | CSV | 213 | 1 | Metadata lab | 2026-11-19T14:57:03Z → 2026-11-19T15:00:29Z | checksum OK, 9 cột, `98843756e4e4` |
| `../datasets/raw/R402_gapis_20261119T145703Z/run.json` | JSON | 560 | 1 | Metadata lab | 2026-11-19T14:57:03Z → 2026-11-19T15:00:29Z (collect 2026-11-19T15:02:02Z) | checksum OK, 15 cột, `92478ad050dc` |
| `../datasets/raw/R403_gapis_20261119T150416Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `863a0ed94019` |
| `../datasets/raw/R403_gapis_20261119T150416Z/alerts.json` | JSONL | 16,556 | 5 | Wazuh manager | 2026-11-19T15:04:51.317000+00:00 → 2026-11-19T15:07:43.455000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `de99047ad44f` |
| `../datasets/raw/R403_gapis_20261119T150416Z/eve.json` | JSONL | 488,462 | 66 | Suricata EVE | 2026-11-19T15:04:22.811815+00:00 → 2026-11-19T15:10:30.849379+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, flow=13, stats=3, tls=12, `f10c7fb4ae95` |
| `../datasets/raw/R403_gapis_20261119T150416Z/ground_truth.csv` | CSV | 213 | 1 | Metadata lab | 2026-11-19T15:04:16Z → 2026-11-19T15:09:09Z | checksum OK, 9 cột, `37ba94fffce0` |
| `../datasets/raw/R403_gapis_20261119T150416Z/run.json` | JSON | 560 | 1 | Metadata lab | 2026-11-19T15:04:16Z → 2026-11-19T15:09:09Z (collect 2026-11-19T15:10:33Z) | checksum OK, 15 cột, `7b301b2f2365` |
| `../datasets/raw/R404_gapis_20261119T151338Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `e84d4e26309b` |
| `../datasets/raw/R404_gapis_20261119T151338Z/alerts.json` | JSONL | 33,108 | 10 | Wazuh manager | 2026-11-19T15:15:05.931000+00:00 → 2026-11-19T15:16:28.070000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `291b9f9c1dc6` |
| `../datasets/raw/R404_gapis_20261119T151338Z/eve.json` | JSONL | 348,310 | 62 | Suricata EVE | 2026-11-19T15:13:42.869717+00:00 → 2026-11-19T15:17:50.896789+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, flow=13, stats=3, tls=12, `04e1e549bfd9` |
| `../datasets/raw/R404_gapis_20261119T151338Z/ground_truth.csv` | CSV | 213 | 1 | Metadata lab | 2026-11-19T15:13:38Z → 2026-11-19T15:16:23Z | checksum OK, 9 cột, `2dedae9b5f6d` |
| `../datasets/raw/R404_gapis_20261119T151338Z/run.json` | JSON | 537 | 1 | Metadata lab | 2026-11-19T15:13:38Z → 2026-11-19T15:16:23Z (collect 2026-11-19T15:17:55Z) | checksum OK, 15 cột, `757419c38756` |
| `../datasets/raw/R405_gapis_20261119T152018Z/SHA256SUMS` | text SHA-256 | 311 | 4 | Metadata lab | — | manifest, `85e279d7362b` |
| `../datasets/raw/R405_gapis_20261119T152018Z/alerts.json` | JSONL | 6,602 | 2 | Wazuh manager | 2026-11-19T15:22:56.449000+00:00 → 2026-11-19T15:23:52.509000+00:00 | checksum OK, cột cấp đầu ở record đại diện: wazuh/suricata=9, `de11a4d8fc2d` |
| `../datasets/raw/R405_gapis_20261119T152018Z/eve.json` | JSONL | 606,615 | 77 | Suricata EVE | 2026-11-19T15:20:22.914457+00:00 → 2026-11-19T15:28:06.959699+00:00 | checksum OK, cột cấp đầu ở record đại diện: alert=19, flow=13, stats=3, tls=12, `20a6ca219796` |
| `../datasets/raw/R405_gapis_20261119T152018Z/ground_truth.csv` | CSV | 213 | 1 | Metadata lab | 2026-11-19T15:20:18Z → 2026-11-19T15:26:46Z | checksum OK, 9 cột, `f9b0f33b87fd` |
| `../datasets/raw/R405_gapis_20261119T152018Z/run.json` | JSON | 543 | 1 | Metadata lab | 2026-11-19T15:20:18Z → 2026-11-19T15:26:46Z (collect 2026-11-19T15:28:14Z) | checksum OK, 15 cột, `a3f24186b1e4` |

### snapshots — 41 tệp, 4,610,374,511 B

| Path | Format | Bytes | Records | Source | Time range UTC | Status / SHA-256 prefix |
| --- | --- | --- | --- | --- | --- | --- |
| `../datasets/snapshots/R101_scan_20261119T024745Z/alerts.snapshot.jsonl` | JSONL | 28,699 | 35 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T02:48:12.953000+00:00 | prefix —, 0 B; khớp raw cùng run 1 dòng, `752875e368fd` |
| `../datasets/snapshots/R101_scan_20261119T024745Z/eve.snapshot.jsonl` | JSONL | 136,988,507 | 43,830 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T02:50:43.751380+00:00 | prefix —, 0 B; khớp raw cùng run 1,045 dòng, `0a79b8be9edd` |
| `../datasets/snapshots/R102_scan_20261119T025718Z/alerts.snapshot.jsonl` | JSONL | 57,074 | 50 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T03:01:06.221000+00:00 | prefix R101_scan_20261119T024745Z, 28,699 B; khớp raw cùng run 0 dòng, `fd8641697733` |
| `../datasets/snapshots/R102_scan_20261119T030144Z/alerts.snapshot.jsonl` | JSONL | 195,233 | 123 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T03:13:16.158000+00:00 | prefix R102_scan_20261119T025718Z, 57,074 B; khớp raw cùng run 70 dòng, `c92aa3f22988` |
| `../datasets/snapshots/R102_scan_20261119T030144Z/eve.snapshot.jsonl` | JSONL | 223,429,535 | 184,793 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T03:15:31.905846+00:00 | prefix R101_scan_20261119T024745Z, 136,988,507 B; khớp raw cùng run 124,004 dòng, `f338ebc4af12` |
| `../datasets/snapshots/R103_scan_20261119T031957Z/alerts.snapshot.jsonl` | JSONL | 216,823 | 142 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T03:16:50.501000+00:00 | prefix R102_scan_20261119T030144Z, 195,233 B; khớp raw cùng run 0 dòng, `3908f6972c2f` |
| `../datasets/snapshots/R103_scan_20261119T031957Z/eve.snapshot.jsonl` | JSONL | 223,899,573 | 184,869 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T03:22:19.967571+00:00 | prefix R102_scan_20261119T030144Z, 223,429,535 B; khớp raw cùng run 20 dòng, `c10aa7482140` |
| `../datasets/snapshots/R104_scan_20261119T032606Z/alerts.snapshot.jsonl` | JSONL | 218,141 | 143 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T03:26:46.101000+00:00 | prefix R103_scan_20261119T031957Z, 216,823 B; khớp raw cùng run 1 dòng, `2efcb78b9fd8` |
| `../datasets/snapshots/R104_scan_20261119T032606Z/eve.snapshot.jsonl` | JSONL | 224,664,656 | 185,582 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T03:29:16.024577+00:00 | prefix R103_scan_20261119T031957Z, 223,899,573 B; khớp raw cùng run 683 dòng, `9ce57d43d1ee` |
| `../datasets/snapshots/R105_scan_20261119T033143Z/alerts.snapshot.jsonl` | JSONL | 225,735 | 148 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T03:32:04.432000+00:00 | prefix R104_scan_20261119T032606Z, 218,141 B; khớp raw cùng run 5 dòng, `4f97ded498a9` |
| `../datasets/snapshots/R105_scan_20261119T033143Z/eve.snapshot.jsonl` | JSONL | 224,946,590 | 185,654 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T03:33:08.056368+00:00 | prefix R104_scan_20261119T032606Z, 224,664,656 B; khớp raw cùng run 52 dòng, `0330a8ba1673` |
| `../datasets/snapshots/R201_brute_20261119T045634Z/alerts.snapshot.jsonl` | JSONL | 449,500 | 368 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T04:57:09.618000+00:00 | prefix R105_scan_20261119T033143Z, 225,735 B; khớp raw cùng run 60 dòng, `e7f2e73ae7e8` |
| `../datasets/snapshots/R201_brute_20261119T045634Z/eve.snapshot.jsonl` | JSONL | 231,815,310 | 186,565 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T05:14:44.884555+00:00 | prefix R105_scan_20261119T033143Z, 224,946,590 B; khớp raw cùng run 31 dòng, `53fa97b26897` |
| `../datasets/snapshots/R202_brute_20261119T051551Z/alerts.snapshot.jsonl` | JSONL | 581,390 | 492 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T05:16:54.795000+00:00 | prefix R201_brute_20261119T045634Z, 449,500 B; khớp raw cùng run 112 dòng, `7869d0914d4c` |
| `../datasets/snapshots/R202_brute_20261119T051551Z/eve.snapshot.jsonl` | JSONL | 232,093,357 | 186,615 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T05:18:44.918419+00:00 | prefix R201_brute_20261119T045634Z, 231,815,310 B; khớp raw cùng run 41 dòng, `ebe402332305` |
| `../datasets/snapshots/R203_brute_20261119T052004Z/alerts.snapshot.jsonl` | JSONL | 846,448 | 740 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T05:22:23.133000+00:00 | prefix R202_brute_20261119T051551Z, 581,390 B; khớp raw cùng run 236 dòng, `dcd8913c9b34` |
| `../datasets/snapshots/R203_brute_20261119T052004Z/eve.snapshot.jsonl` | JSONL | 232,476,818 | 186,690 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T05:24:12.961715+00:00 | prefix R202_brute_20261119T051551Z, 232,093,357 B; khớp raw cùng run 59 dòng, `7d791c432567` |
| `../datasets/snapshots/R204_brute_20261119T052618Z/alerts.snapshot.jsonl` | JSONL | 1,226,573 | 1,094 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T05:28:25.517000+00:00 | prefix R203_brute_20261119T052004Z, 846,448 B; khớp raw cùng run 342 dòng, `1442694cf703` |
| `../datasets/snapshots/R204_brute_20261119T052618Z/eve.snapshot.jsonl` | JSONL | 232,892,198 | 186,778 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T05:30:05.012880+00:00 | prefix R203_brute_20261119T052004Z, 232,476,818 B; khớp raw cùng run 71 dòng, `5da9aecca50d` |
| `../datasets/snapshots/R205_brute_20261119T053203Z/alerts.snapshot.jsonl` | JSONL | 1,278,217 | 1,144 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T05:32:45.797000+00:00 | prefix R204_brute_20261119T052618Z, 1,226,573 B; khớp raw cùng run 38 dòng, `f8ed6bfd8fc3` |
| `../datasets/snapshots/R205_brute_20261119T053203Z/eve.snapshot.jsonl` | JSONL | 233,210,728 | 186,825 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T05:34:45.050275+00:00 | prefix R204_brute_20261119T052618Z, 232,892,198 B; khớp raw cùng run 30 dòng, `e0d1e7801c06` |
| `../datasets/snapshots/R301_httpbeacon_20261119T072843Z/alerts.snapshot.jsonl` | JSONL | 1,311,602 | 1,164 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T07:31:02.157000+00:00 | prefix R205_brute_20261119T053203Z, 1,278,217 B; khớp raw cùng run 8 dòng, `480d4a961239` |
| `../datasets/snapshots/R301_httpbeacon_20261119T072843Z/eve.snapshot.jsonl` | JSONL | 234,950,726 | 187,134 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T07:35:01.278158+00:00 | prefix R205_brute_20261119T053203Z, 233,210,728 B; khớp raw cùng run 80 dòng, `617a538aeb86` |
| `../datasets/snapshots/R302_httpbeacon_20261119T073856Z/alerts.snapshot.jsonl` | JSONL | 1,336,476 | 1,177 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T07:41:08.778000+00:00 | prefix R301_httpbeacon_20261119T072843Z, 1,311,602 B; khớp raw cùng run 7 dòng, `8c52583fd209` |
| `../datasets/snapshots/R302_httpbeacon_20261119T073856Z/eve.snapshot.jsonl` | JSONL | 235,471,265 | 187,221 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T07:42:29.349549+00:00 | prefix R301_httpbeacon_20261119T072843Z, 234,950,726 B; khớp raw cùng run 56 dòng, `992e7a632155` |
| `../datasets/snapshots/R303_httpbeacon_20261119T074523Z/alerts.snapshot.jsonl` | JSONL | 1,361,353 | 1,190 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T07:48:15.229000+00:00 | prefix R302_httpbeacon_20261119T073856Z, 1,336,476 B; khớp raw cùng run 7 dòng, `142427749cc6` |
| `../datasets/snapshots/R303_httpbeacon_20261119T074523Z/eve.snapshot.jsonl` | JSONL | 235,964,654 | 187,304 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T07:49:33.421321+00:00 | prefix R302_httpbeacon_20261119T073856Z, 235,471,265 B; khớp raw cùng run 60 dòng, `fa47bbf3d603` |
| `../datasets/snapshots/R304_httpbeacon_20261119T075342Z/alerts.snapshot.jsonl` | JSONL | 1,388,950 | 1,204 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T07:55:35.670000+00:00 | prefix R303_httpbeacon_20261119T074523Z, 1,361,353 B; khớp raw cùng run 8 dòng, `57cdf27bda0b` |
| `../datasets/snapshots/R304_httpbeacon_20261119T075342Z/eve.snapshot.jsonl` | JSONL | 236,532,224 | 187,399 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T07:57:41.466957+00:00 | prefix R303_httpbeacon_20261119T074523Z, 235,964,654 B; khớp raw cùng run 60 dòng, `5e1858ad63d2` |
| `../datasets/snapshots/R305_httpbeacon_20261119T080039Z/alerts.snapshot.jsonl` | JSONL | 1,413,824 | 1,217 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T08:04:16.188000+00:00 | prefix R304_httpbeacon_20261119T075342Z, 1,388,950 B; khớp raw cùng run 7 dòng, `bc2ff51cd944` |
| `../datasets/snapshots/R305_httpbeacon_20261119T080039Z/eve.snapshot.jsonl` | JSONL | 237,123,787 | 187,493 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T08:06:13.510666+00:00 | prefix R304_httpbeacon_20261119T075342Z, 236,532,224 B; khớp raw cùng run 70 dòng, `35db4e1f04ab` |
| `../datasets/snapshots/R401_gapis_20261119T145104Z/alerts.snapshot.jsonl` | JSONL | 1,435,965 | 1,229 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T14:53:10.468000+00:00 | prefix R305_httpbeacon_20261119T080039Z, 1,413,824 B; khớp raw cùng run 5 dòng, `e56c34427612` |
| `../datasets/snapshots/R401_gapis_20261119T145104Z/eve.snapshot.jsonl` | JSONL | 241,769,471 | 188,113 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T14:55:02.748821+00:00 | prefix R305_httpbeacon_20261119T080039Z, 237,123,787 B; khớp raw cùng run 50 dòng, `25c026546fe7` |
| `../datasets/snapshots/R402_gapis_20261119T145703Z/alerts.snapshot.jsonl` | JSONL | 1,473,610 | 1,245 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T15:00:09.008000+00:00 | prefix R401_gapis_20261119T145104Z, 1,435,965 B; khớp raw cùng run 10 dòng, `f272152adeff` |
| `../datasets/snapshots/R402_gapis_20261119T145703Z/eve.snapshot.jsonl` | JSONL | 242,256,403 | 188,191 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T15:01:58.793816+00:00 | prefix R401_gapis_20261119T145104Z, 241,769,471 B; khớp raw cùng run 61 dòng, `0ca503f27350` |
| `../datasets/snapshots/R403_gapis_20261119T150416Z/alerts.snapshot.jsonl` | JSONL | 1,495,305 | 1,256 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T15:07:43.455000+00:00 | prefix R402_gapis_20261119T145703Z, 1,473,610 B; khớp raw cùng run 5 dòng, `95c4cdeddf8a` |
| `../datasets/snapshots/R403_gapis_20261119T150416Z/eve.snapshot.jsonl` | JSONL | 242,844,378 | 188,276 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T15:10:30.849379+00:00 | prefix R402_gapis_20261119T145703Z, 242,256,403 B; khớp raw cùng run 66 dòng, `2a34a64e68df` |
| `../datasets/snapshots/R404_gapis_20261119T151338Z/alerts.snapshot.jsonl` | JSONL | 1,532,902 | 1,272 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T15:16:28.070000+00:00 | prefix R403_gapis_20261119T150416Z, 1,495,305 B; khớp raw cùng run 10 dòng, `41fd063419c9` |
| `../datasets/snapshots/R404_gapis_20261119T151338Z/eve.snapshot.jsonl` | JSONL | 243,361,748 | 188,363 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T15:17:50.896789+00:00 | prefix R403_gapis_20261119T150416Z, 242,844,378 B; khớp raw cùng run 62 dòng, `baea02bf8a56` |
| `../datasets/snapshots/R405_gapis_20261119T152018Z/alerts.snapshot.jsonl` | JSONL | 1,545,033 | 1,280 | Wazuh manager | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T15:23:52.509000+00:00 | prefix R404_gapis_20261119T151338Z, 1,532,902 B; khớp raw cùng run 2 dòng, `f96f0ed44e53` |
| `../datasets/snapshots/R405_gapis_20261119T152018Z/eve.snapshot.jsonl` | JSONL | 244,063,730 | 188,460 | Suricata EVE | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T15:28:06.959699+00:00 | prefix R404_gapis_20261119T151338Z, 243,361,748 B; khớp raw cùng run 77 dòng, `ff840f983741` |

## 4. Dataset Provenance & Sample Unit

| Nguồn | Đơn vị | Nguồn gốc và giới hạn |
|---|---|---|
| `raw/<run>/eve.json` | Một EVE event theo `event_type`. `flow` là bản tóm tắt flow hai chiều, `http`/`tls`/`ssh` là log giao thức, `alert` là kết quả signature, `stats` là bộ đếm sensor | VERIFIED schema và timestamp. `scripts/filter_run.py:12–40` lọc `[start,end)` theo `timestamp` có offset và ghi JSONL. Quan hệ raw/snapshot được đối chiếu bằng đối tượng JSON chuẩn hóa ở mục 6. Lệnh export gốc từng phiên UNKNOWN |
| `raw/<run>/alerts.json` | Một alert do Wazuh manager phát, có ID và thông tin rule/decoder | VERIFIED Wazuh bọc Suricata trong `data`/`full_log`, đồng thời có alert SSH từ decoder/tiền giải mã riêng. Có độ trễ tương quan và trùng biểu diễn với EVE. Phân loại `wazuh/suricata` khi `data.event_type=alert` kèm `data.alert`, sau đó `wazuh/sshd` theo decoder hoặc predecoder, phần còn lại `wazuh/other` |
| `raw/<run>/ground_truth.csv` | Một episode được khai báo theo run, host và thời gian | VERIFIED CSV có 9 cột. Đây là annotation kịch bản lab, không có khóa ánh xạ mỗi event. Trường `success` là kết quả được khai báo cho episode. Quy trình xác minh từng `evidence` và tính độc lập của người gán nhãn UNKNOWN |
| `raw/<run>/run.json` | Một manifest phiên với mốc hoạt động và thu thập | VERIFIED mô tả ngữ cảnh, không nhập vào model. Run key vật lý dùng toàn bộ tên thư mục, gồm cả timestamp |
| `snapshots/<run>/...` | Bản sao log lịch sử tích lũy tại thời điểm thu (xem chứng cứ tiền tố ở mục 6) | VERIFIED bằng SHA-256 từng file và tiền tố byte. Chỉ dùng để đối soát/phục hồi cửa sổ đã duyệt. Nguồn bổ sung benign chỉ khi có annotation riêng, xác nhận lịch lab và nguồn |
| Kịch bản lab | Thực hiện có kiểm soát, cùng môi trường | README/tài liệu mô tả home lab. Log được hệ thống phát sinh từ hoạt động có kịch bản. Mức đại diện cho lưu lượng vận hành độc lập UNKNOWN |

## 5. Full Schema / Data Dictionary

**VERIFIED** cho path xuất hiện trong phạm vi profiler. JSON path dùng dấu chấm; object và array có dtype riêng. Array được thống kê như một giá trị JSON, cardinality theo cả array; array MITRE có giá trị ID/tactic/technique tại các path tương ứng. Dtype là kiểu JSON/Python quan sát. `abs/null/empty` tách field vắng, null và chuỗi/mảng/object trống; missing% là tỷ lệ hợp của ba trường hợp trên số record cùng subtype được profile. Distinct bỏ null, bao gồm giá trị rỗng và chặn trên mỗi path ở >1.024 bằng digest 96-bit. Dải theo thứ tự `min / p05 / p50 / p95 / max`, với int/float dùng giá trị, str/list dùng độ dài. Min/max **VERIFIED** trong mẫu đã profile; quantile **ESTIMATED** bằng reservoir. Ví dụ số là min quan sát nếu chỉ numeric; ví dụ kiểu/định danh là ký hiệu đã che. Mục 9 có record thực đã rút gọn. Giá trị object/trường sâu có dtype riêng. Hàng `stats` là mẫu systematic 1/64, nên path hiếm ngoài mẫu còn UNKNOWN.

Để tránh lặp dictionary, bảng raw chứa toàn bộ path của raw; hai scope còn lại liệt kê path mới hoặc khác tập dtype theo subtype. JSON tổng hợp của script chứa số liệu theo scope cho cả các path trùng. Subtype khác nhau có mẫu số riêng.

### raw EVE / Wazuh

Số trường quan sát hoặc đi vào profile theo subtype: alert=64, anomaly=17, dns=21, fileinfo=29, flow=41, http=22, mdns=19, snmp=17, ssh=18, stats=599, tftp=15, tls=21, wazuh/sshd=44, wazuh/suricata=88.

<details>
<summary>alert — 64 paths, 145/145 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `alert` | dict=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 8 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `alert.action` | str=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `alert.category` | str=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 75.86% (0/0/110) | 4 | `<redacted>` | 0 / 0 / 0 / 29 / 31 | raw EVE / Wazuh | 0/0 |
| `alert.gid` | int=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `1` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `alert.metadata` | dict=70 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 51.72% (75/0/0) | 4 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `alert.metadata.confidence` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (144/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `alert.metadata.created_at` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (144/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `alert.metadata.mitre` | list=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 74.48% (108/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `alert.metadata.mitre_technique` | list=32 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 77.93% (113/0/0) | 2 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `alert.metadata.signature_severity` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (144/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `alert.metadata.tag` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (144/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `alert.metadata.updated_at` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (144/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `alert.rev` | int=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 3 | `1` | 1 / 1 / 1 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `alert.severity` | int=145 | Mức do producer/rule gán; ordinal theo nguồn | 0.00% (0/0/0) | 3 | `1` | 1 / 1 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `alert.signature` | str=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 8 | `<redacted>` | 28 / 34 / 36 / 57 / 57 | raw EVE / Wazuh | 0/0 |
| `alert.signature_id` | int=145 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 8 | `1000001` | 1000001 / 1000002 / 1000003 / 9100005 / 9100005 | raw EVE / Wazuh | 0/0 |
| `app_proto` | str=70 | Enum lớp ứng dụng, giao vận hoặc subtype event | 51.72% (75/0/0) | 3 | `<redacted>` | 3 / 3 / 4 / 4 / 6 | raw EVE / Wazuh | 0/0 |
| `dest_ip` | str=145 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=141 | Cổng L4; miền 0..65535 | 2.76% (4/0/0) | 74 | `15` | 15 / 443 / 8080 / 57308 / 64592 | raw EVE / Wazuh | 0/0 |
| `direction` | str=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=145 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `flow` | dict=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 136 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `flow.bytes_toclient` | int=145 | Byte; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 4 | `0` | 0 / 0 / 0 / 1642 / 1642 | raw EVE / Wazuh | 0/0 |
| `flow.bytes_toserver` | int=145 | Byte; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 7 | `60` | 60 / 74 / 162 / 789 / 789 | raw EVE / Wazuh | 0/0 |
| `flow.dest_ip` | str=145 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `flow.dest_port` | int=141 | Cổng L4; miền 0..65535 | 2.76% (4/0/0) | 74 | `15` | 15 / 443 / 8080 / 57308 / 64592 | raw EVE / Wazuh | 0/0 |
| `flow.pkts_toclient` | int=145 | Packet; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 3 | `0` | 0 / 0 / 0 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `flow.pkts_toserver` | int=145 | Packet; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 3 | `1` | 1 / 1 / 1 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `flow.src_ip` | str=145 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `flow.src_port` | int=141 | Cổng L4; miền 0..65535 | 2.76% (4/0/0) | 132 | `33436` | 33436 / 35304 / 46906 / 58198 / 60790 | raw EVE / Wazuh | 0/0 |
| `flow.start` | str=145 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 134 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=145 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 134 | `37306840830295` | 37306840830295 / 59450470464272 / 1080652532406879 / 2039235874117401 / 2246691235919160 | raw EVE / Wazuh | 0/0 |
| `http` | dict=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 74.48% (108/0/0) | 5 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `http.hostname` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.48% (108/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `http.http_content_type` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.48% (108/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `http.http_method` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.48% (108/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `http.http_port` | int=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.48% (108/0/0) | 1 | `8080` | 8080 / 8080 / 8080 / 8080 / 8080 | raw EVE / Wazuh | 0/0 |
| `http.http_user_agent` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.48% (108/0/0) | 1 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `http.length` | int=37 | Độ dài ứng dụng hoặc tệp, byte | 74.48% (108/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `http.protocol` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.48% (108/0/0) | 1 | `<redacted>` | 8 / 8 / 8 / 8 / 8 | raw EVE / Wazuh | 0/0 |
| `http.status` | int=37 | Mã trạng thái HTTP | 74.48% (108/0/0) | 1 | `200` | 200 / 200 / 200 / 200 / 200 | raw EVE / Wazuh | 0/0 |
| `http.url` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.48% (108/0/0) | 5 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `icmp_code` | int=4 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 97.24% (141/0/0) | 2 | `0` | 0 / 0 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `icmp_type` | int=4 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 97.24% (141/0/0) | 2 | `0` | 0 / 0 / 8 / 8 / 8 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=145 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=145 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 3 | `<redacted>` | 3 / 3 / 3 / 3 / 4 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=145 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=141 | Cổng L4; miền 0..65535 | 2.76% (4/0/0) | 132 | `33436` | 33436 / 35304 / 46906 / 58198 / 60790 | raw EVE / Wazuh | 0/0 |
| `tc_progress` | str=69 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 52.41% (76/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 21 / 21 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=145 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 136 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `tls` | dict=32 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 77.93% (113/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `tls.ja3` | dict=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `tls.ja3.hash` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `<redacted>` | 32 / 32 / 32 / 32 / 32 | raw EVE / Wazuh | 0/0 |
| `tls.ja3.string` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `<redacted>` | 171 / 171 / 171 / 171 / 171 | raw EVE / Wazuh | 0/0 |
| `tls.ja3s` | dict=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `tls.ja3s.hash` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `<redacted>` | 32 / 32 / 32 / 32 / 32 | raw EVE / Wazuh | 0/0 |
| `tls.ja3s.string` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `<redacted>` | 14 / 14 / 14 / 14 / 14 | raw EVE / Wazuh | 0/0 |
| `tls.ja4` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `<redacted>` | 36 / 36 / 36 / 36 / 36 | raw EVE / Wazuh | 0/0 |
| `tls.sni` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `<redacted>` | 18 / 18 / 18 / 18 / 18 | raw EVE / Wazuh | 0/0 |
| `tls.version` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.93% (113/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `ts_progress` | str=69 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 52.41% (76/0/0) | 2 | `<redacted>` | 16 / 16 / 16 / 17 / 17 | raw EVE / Wazuh | 0/0 |
| `tx_id` | int=69 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 52.41% (76/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>anomaly — 17 paths, 12/12 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `anomaly` | dict=12 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `anomaly.app_proto` | str=12 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 2 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `anomaly.event` | str=12 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `<redacted>` | 10 / 10 / 10 / 16 / 16 | raw EVE / Wazuh | 0/0 |
| `anomaly.layer` | str=12 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 12 / 12 / 12 / 12 / 12 | raw EVE / Wazuh | 0/0 |
| `anomaly.type` | str=12 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 8 / 8 / 8 / 8 / 8 | raw EVE / Wazuh | 0/0 |
| `dest_ip` | str=12 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=12 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 2 | `161` | 161 / 161 / 5353 / 5353 / 5353 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=12 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=12 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 12 | `7719136868352` | 7719136868352 / 7719136868352 / 975093555238732 / 1955194843897163 / 2019641235373810 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=12 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=12 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=12 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=12 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=12 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=12 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 7 | `38771` | 38771 / 38771 / 38775 / 38781 / 38783 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=12 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 12 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `tx_id` | int=12 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 0 / 1 / 1 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>dns — 21 paths, 6/6 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dest_ip` | str=6 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=6 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `53` | 53 / 53 / 53 / 53 / 53 | raw EVE / Wazuh | 0/0 |
| `dns` | dict=6 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `dns.flags` | str=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 2 | `<redacted>` | 1 / 1 / 1 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `dns.id` | int=6 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 0 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `dns.opcode` | int=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `dns.queries` | list=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 2 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `dns.rcode` | str=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `dns.rd` | bool=3 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 50.00% (3/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `dns.tx_id` | int=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 0 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `dns.type` | str=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `dns.version` | int=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `3` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=6 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=6 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 3 | `585681401735525` | 585681401735525 / 585681401735525 / 714215419129120 / 836204177585769 / 836204177585769 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=6 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=6 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=6 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=6 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=6 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=6 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 3 | `38771` | 38771 / 38771 / 38773 / 38775 / 38775 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=6 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 6 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>fileinfo — 29 paths, 37/37 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `app_proto` | str=37 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `dest_ip` | str=37 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=37 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 37 | `33436` | 33436 / 34116 / 47816 / 59496 / 60660 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=37 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 8 / 8 / 8 / 8 / 8 | raw EVE / Wazuh | 0/0 |
| `fileinfo` | dict=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `fileinfo.filename` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 | raw EVE / Wazuh | 0/0 |
| `fileinfo.gaps` | bool=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `fileinfo.size` | int=37 | Độ dài ứng dụng hoặc tệp, byte | 0.00% (0/0/0) | 1 | `6` | 6 / 6 / 6 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `fileinfo.state` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `fileinfo.stored` | bool=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `fileinfo.tx_id` | int=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=37 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 37 | `81572210700990` | 81572210700990 / 117830733021059 / 1104501742844412 / 2191278278404058 / 2246691235919160 | raw EVE / Wazuh | 0/0 |
| `http` | dict=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 5 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `http.hostname` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `http.http_content_type` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `http.http_method` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `http.http_port` | int=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `8080` | 8080 / 8080 / 8080 / 8080 / 8080 | raw EVE / Wazuh | 0/0 |
| `http.http_user_agent` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `http.length` | int=37 | Độ dài ứng dụng hoặc tệp, byte | 0.00% (0/0/0) | 1 | `6` | 6 / 6 / 6 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `http.protocol` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 8 / 8 / 8 / 8 / 8 | raw EVE / Wazuh | 0/0 |
| `http.status` | int=37 | Mã trạng thái HTTP | 0.00% (0/0/0) | 1 | `200` | 200 / 200 / 200 / 200 / 200 | raw EVE / Wazuh | 0/0 |
| `http.url` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 5 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=37 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=37 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=37 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `8080` | 8080 / 8080 / 8080 / 8080 / 8080 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=37 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 37 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>flow — 41 paths, 125,628/125,628 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `app_proto` | str=745 | Enum lớp ứng dụng, giao vận hoặc subtype event | 99.41% (124883/0/0) | 10 | `<redacted>` | 3 / 3 / 6 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `dest_ip` | str=125628 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 5 | `<redacted>` | 11 / 13 / 13 / 13 / 39 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=125623 | Cổng L4; miền 0..65535 | 0.00% (5/0/0) | >1024 | `1` | 1 / 1822 / 36123 / 61869 / 65535 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=125628 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `flow` | dict=125628 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | >1024 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `flow.age` | int=125628 | Tuổi flow, giây | 0.00% (0/0/0) | 16 | `0` | 0 / 0 / 0 / 0 / 118 | raw EVE / Wazuh | 0/0 |
| `flow.alerted` | bool=125628 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | — | — | raw EVE / Wazuh | 0/0 |
| `flow.bytes_toclient` | int=125628 | Byte; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 54 | `0` | 0 / 54 / 54 / 54 / 244997860 | raw EVE / Wazuh | 0/0 |
| `flow.bytes_toserver` | int=125628 | Byte; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 72 | `60` | 60 / 74 / 74 / 74 / 3374637 | raw EVE / Wazuh | 0/0 |
| `flow.end` | str=125628 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | >1024 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `flow.exception_policy` | list=21 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.98% (125607/0/0) | 2 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `flow.pkts_toclient` | int=125628 | Packet; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 21 | `0` | 0 / 1 / 1 / 1 / 191413 | raw EVE / Wazuh | 0/0 |
| `flow.pkts_toserver` | int=125628 | Packet; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 17 | `1` | 1 / 1 / 1 / 1 / 49304 | raw EVE / Wazuh | 0/0 |
| `flow.reason` | str=125628 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `<redacted>` | 7 / 7 / 7 / 7 / 9 | raw EVE / Wazuh | 0/0 |
| `flow.start` | str=125628 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | >1024 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `flow.state` | str=125628 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 3 | `<redacted>` | 3 / 6 / 6 / 6 / 11 | raw EVE / Wazuh | 0/0 |
| `flow.tx_cnt` | int=184 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.85% (125444/0/0) | 3 | `1` | 1 / 1 / 1 / 2 / 3 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=125628 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | >1024 | `17807394266` | 17807394266 / 121129499541108 / 1278071470662865 / 2128828341417234 / 2251796827719852 | raw EVE / Wazuh | 0/0 |
| `icmp_code` | int=5 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 100.00% (125623/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `icmp_type` | int=5 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 100.00% (125623/0/0) | 1 | `133` | 133 / 133 / 133 / 133 / 133 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=125628 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=125628 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `4` | 4 / 4 / 4 / 4 / 6 | raw EVE / Wazuh | 0/0 |
| `metadata` | dict=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 100.00% (125627/0/1) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `proto` | str=125628 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 3 | `<redacted>` | 3 / 3 / 3 / 3 / 9 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=125628 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 5 | `<redacted>` | 12 / 13 / 13 / 13 / 39 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=125623 | Cổng L4; miền 0..65535 | 0.00% (5/0/0) | >1024 | `5353` | 5353 / 33742 / 46514 / 59346 / 61818 | raw EVE / Wazuh | 0/0 |
| `tcp` | dict=125024 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (604/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `tcp.ack` | bool=125019 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (609/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `tcp.cwr` | bool=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 100.00% (125627/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `tcp.ecn` | bool=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 100.00% (125627/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `tcp.fin` | bool=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.88% (125482/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `tcp.psh` | bool=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.88% (125482/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `tcp.rst` | bool=124915 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.57% (713/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `tcp.state` | str=125019 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (609/0/0) | 2 | `<redacted>` | 6 / 6 / 6 / 6 / 11 | raw EVE / Wazuh | 0/0 |
| `tcp.syn` | bool=125019 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (609/0/0) | 1 | — | — | raw EVE / Wazuh | 0/0 |
| `tcp.tc_max_regions` | int=125019 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (609/0/0) | 1 | `1` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `tcp.tcp_flags` | str=125024 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (604/0/0) | 5 | `<redacted>` | 2 / 2 / 2 / 2 / 2 | raw EVE / Wazuh | 0/0 |
| `tcp.tcp_flags_tc` | str=125024 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (604/0/0) | 6 | `<redacted>` | 2 / 2 / 2 / 2 / 2 | raw EVE / Wazuh | 0/0 |
| `tcp.tcp_flags_ts` | str=125024 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (604/0/0) | 9 | `<redacted>` | 2 / 2 / 2 / 2 / 2 | raw EVE / Wazuh | 0/0 |
| `tcp.ts_max_regions` | int=125019 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.48% (609/0/0) | 1 | `1` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=125628 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | >1024 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>http — 22 paths, 37/37 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dest_ip` | str=37 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=37 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `8080` | 8080 / 8080 / 8080 / 8080 / 8080 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=37 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=37 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 37 | `81572210700990` | 81572210700990 / 117830733021059 / 1104501742844412 / 2191278278404058 / 2246691235919160 | raw EVE / Wazuh | 0/0 |
| `http` | dict=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 5 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `http.hostname` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `http.http_content_type` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `http.http_method` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `http.http_port` | int=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `8080` | 8080 / 8080 / 8080 / 8080 / 8080 | raw EVE / Wazuh | 0/0 |
| `http.http_user_agent` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `http.length` | int=37 | Độ dài ứng dụng hoặc tệp, byte | 0.00% (0/0/0) | 1 | `6` | 6 / 6 / 6 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `http.protocol` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 8 / 8 / 8 / 8 / 8 | raw EVE / Wazuh | 0/0 |
| `http.status` | int=37 | Mã trạng thái HTTP | 0.00% (0/0/0) | 1 | `200` | 200 / 200 / 200 / 200 / 200 | raw EVE / Wazuh | 0/0 |
| `http.url` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 5 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=37 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=37 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=37 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 37 | `33436` | 33436 / 34116 / 47816 / 59496 / 60660 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=37 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 37 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `tx_id` | int=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>mdns — 19 paths, 23/23 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dest_ip` | str=23 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 3 | `<redacted>` | 11 / 13 / 13 / 13 / 39 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=23 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `5353` | 5353 / 5353 / 5353 / 5353 / 5353 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=23 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=23 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 9 | `7719136868352` | 7719136868352 / 7719136868352 / 1707579556983381 / 2019641235373810 / 2019641235373810 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=23 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=23 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `4` | 4 / 4 / 4 / 4 / 6 | raw EVE / Wazuh | 0/0 |
| `mdns` | dict=23 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 4 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `mdns.authorities` | list=7 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 69.57% (16/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `mdns.flags` | list=7 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 69.57% (16/0/0) | 1 | `[...]` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `mdns.id` | int=23 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 0 / 58112 / 58112 | raw EVE / Wazuh | 0/0 |
| `mdns.opcode` | int=23 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `mdns.queries` | list=23 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 4 | `[...]` | 1 / 1 / 1 / 1 / 2 | raw EVE / Wazuh | 0/0 |
| `mdns.rcode` | int=23 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 0 / 10 / 10 | raw EVE / Wazuh | 0/0 |
| `mdns.type` | str=23 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=23 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=23 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=23 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 3 | `<redacted>` | 13 / 13 / 13 / 13 / 39 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=23 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 8 | `5353` | 5353 / 5353 / 38777 / 38783 / 38783 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=23 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 19 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>snmp — 17 paths, 10/10 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dest_ip` | str=10 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=10 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `161` | 161 / 161 / 161 / 161 / 161 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=10 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=10 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 5 | `846883409749095` | 846883409749095 / 846883409749095 / 975093555238732 / 1106127056444454 / 1106127056444454 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=10 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=10 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=10 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=10 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `snmp` | dict=10 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `snmp.community` | str=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 50.00% (5/0/0) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `snmp.pdu_type` | str=10 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 11 / 11 / 11 / 11 / 11 | raw EVE / Wazuh | 0/0 |
| `snmp.usm` | str=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 100.00% (5/0/5) | 1 | `<redacted>` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `snmp.vars` | list=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 50.00% (5/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `snmp.version` | int=10 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `1` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=10 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=10 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 5 | `38771` | 38771 / 38771 / 38775 / 38779 / 38779 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=10 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 9 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>ssh — 18 paths, 66/66 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dest_ip` | str=66 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=66 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `22` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=66 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=66 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 66 | `32917376618945` | 32917376618945 / 130835179104795 / 942262637531063 / 2024755507754805 / 2191176606079481 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=66 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=66 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=66 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `<redacted>` | 9 / 9 / 9 / 9 / 21 | raw EVE / Wazuh | 0/0 |
| `proto` | str=66 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=66 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=66 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 66 | `34884` | 34884 / 34920 / 46802 / 57992 / 58026 | raw EVE / Wazuh | 0/0 |
| `ssh` | dict=66 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 5 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `ssh.client` | dict=64 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 3.03% (2/0/0) | 4 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `ssh.client.proto_version` | str=64 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 3.03% (2/0/0) | 2 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `ssh.client.software_version` | str=64 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 3.03% (2/0/0) | 4 | `<redacted>` | 11 / 13 / 13 / 17 / 17 | raw EVE / Wazuh | 0/0 |
| `ssh.server` | dict=66 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `ssh.server.proto_version` | str=66 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `ssh.server.software_version` | str=66 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=66 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 66 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>stats — 599 paths, 11/663 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `event_type` | str=11 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `stats` | dict=11 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.bittorrent-dht` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.bittorrent-dht.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.bittorrent-dht.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.bittorrent-dht.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_tcp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_tcp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_tcp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_tcp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_udp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_udp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_udp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dcerpc_udp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dhcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dhcp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dhcp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dhcp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_tcp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_tcp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_tcp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_tcp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_udp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_udp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_udp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.dns_udp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.doh2` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.doh2.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.doh2.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.doh2.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.doh2.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.failed_tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.failed_tcp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp-data` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp-data.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp-data.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp-data.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp-data.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ftp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http2` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http2.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http2.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http2.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.http2.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ike` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ike.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ike.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ike.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_tcp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_tcp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_tcp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_tcp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_udp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_udp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_udp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.krb5_udp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_tcp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_tcp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_tcp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_tcp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_udp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_udp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_udp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ldap_udp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mdns` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mdns.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mdns.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mdns.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mqtt` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mqtt.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mqtt.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mqtt.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.mqtt.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_tcp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_tcp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_tcp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_tcp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_udp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_udp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_udp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.nfs_udp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ntp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ntp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ntp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ntp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.pop3` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.pop3.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.pop3.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.pop3.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.pop3.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.quic` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.quic.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.quic.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.quic.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rdp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rdp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rdp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rdp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rdp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rfb` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rfb.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rfb.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rfb.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.rfb.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_tcp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_tcp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_tcp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_tcp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_udp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_udp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_udp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.sip_udp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smb` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smb.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smb.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smb.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smb.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smtp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smtp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smtp.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smtp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.smtp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.snmp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.snmp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.snmp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.snmp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ssh` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ssh.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ssh.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ssh.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.ssh.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.telnet` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.telnet.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.telnet.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.telnet.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.telnet.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tftp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tftp.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tftp.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tftp.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tls` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tls.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tls.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tls.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.tls.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.websocket` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.websocket.alloc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.websocket.gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.websocket.internal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.error.websocket.parser` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.expectations` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.bittorrent-dht` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.dcerpc_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.dcerpc_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.dhcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.dns_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.dns_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.doh2` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.failed_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 4 | `0` | 0 / 0 / 3 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.failed_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 4 | `1` | 1 / 1 / 578 / 589 / 589 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.ftp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.ftp-data` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.http` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 4 | `0` | 0 / 0 / 8 / 37 / 37 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.http2` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.ike` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.imap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.krb5_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.krb5_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.ldap_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.ldap_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.mdns` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 6 | `10` | 10 / 10 / 35 / 41 / 41 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.mqtt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.nfs_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.nfs_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.ntp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.pop3` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.quic` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.rdp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.rfb` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.sip_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.sip_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.smb` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.smtp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.snmp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.ssh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 137 / 145 / 146 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.telnet` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.tftp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.tls` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 4 | `0` | 0 / 0 / 0 / 24 / 39 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.flow.websocket` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.bittorrent-dht` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.dcerpc_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.dcerpc_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.dhcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.dns_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.dns_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 6 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.doh2` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.ftp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.ftp-data` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.http` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 4 | `0` | 0 / 0 / 8 / 37 / 37 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.http2` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.ike` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.krb5_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.krb5_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.ldap_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.ldap_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.mdns` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 6 | `24` | 24 / 24 / 123 / 173 / 173 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.mqtt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.nfs_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.nfs_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.ntp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 10 / 10 / 10 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.pop3` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.quic` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.rdp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.rfb` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.sip_tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.sip_udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.smb` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.smtp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.snmp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 10 / 10 / 10 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.ssh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.telnet` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.tftp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.tls` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.app_layer.tx.websocket` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.capture` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.capture.afpacket` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.capture.afpacket.busy_loop_avg` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.capture.afpacket.poll_data` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `887` | 887 / 887 / 153710 / 173905 / 176062 | raw EVE / Wazuh | 0/0 |
| `stats.capture.afpacket.poll_errors` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.capture.afpacket.poll_signal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.capture.afpacket.poll_timeout` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `15502` | 15502 / 15502 / 221351 / 362753 / 375588 | raw EVE / Wazuh | 0/0 |
| `stats.capture.afpacket.polls` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `16389` | 16389 / 16389 / 375061 / 536658 / 551650 | raw EVE / Wazuh | 0/0 |
| `stats.capture.afpacket.send_errors` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.capture.errors` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.capture.kernel_drops` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `0` | 0 / 0 / 15255 / 15255 / 15255 | raw EVE / Wazuh | 0/0 |
| `stats.capture.kernel_packets` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `1701` | 1701 / 1701 / 3710135 / 5650164 / 5867876 | raw EVE / Wazuh | 0/0 |
| `stats.decoder` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.arp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `32` | 32 / 32 / 586 / 993 / 1061 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.avg_pkt_size` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `378` | 378 / 378 / 984 / 1007 / 1014 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.bytes` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `644501` | 644501 / 644501 / 3637814064 / 5679131595 / 5937633067 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.chdlc` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.erspan` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.esp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ethernet` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `1701` | 1701 / 1701 / 3694880 / 5634909 / 5852621 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 4 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.afpacket` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.afpacket.trunc_pkt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.chdlc` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.chdlc.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.dce` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.dce.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.erspan` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.erspan.header_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.erspan.too_many_vlan_layers` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.erspan.unsupported_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.esp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.esp.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ethernet` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ethernet.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ethernet.unknown_ethertype` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.geneve` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.geneve.unknown_payload_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version0_flags` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version0_hdr_too_big` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version0_malformed_sre_hdr` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version0_recur` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_chksum` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_flags` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_hdr_too_big` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_malformed_sre_hdr` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_no_key` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_recur` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_route` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_ssr` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.version1_wrong_protocol` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.gre.wrong_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv4` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv4.ipv4_trunc_pkt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv4.ipv4_unknown_ver` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv4.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv4.unknown_code` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 2 / 2 / 2 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv4.unknown_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6.experimentation_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6.ipv6_trunc_pkt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6.ipv6_unknown_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6.mld_message_with_invalid_hl` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6.unassigned_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6.unknown_code` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.icmpv6.unknown_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ieee8021ah` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ieee8021ah.header_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipraw` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipraw.invalid_ip_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.frag_ignored` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.frag_overlap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.frag_pkt_too_large` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.hlen_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.icmpv6` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.iplen_smaller_than_hlen` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.opt_duplicate` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.opt_eol_required` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.opt_invalid` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.opt_invalid_len` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.opt_malformed` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.opt_pad_required` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `0` | 0 / 0 / 17 / 29 / 29 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.opt_unknown` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.trunc_pkt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv4.wrong_ip_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.data_after_none_header` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.dstopts_only_padding` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.dstopts_unknown_opt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_ah_res_not_null` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_dupl_ah` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_dupl_dh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_dupl_eh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_dupl_fh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_dupl_hh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_dupl_rh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_invalid_optlen` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.exthdr_useless_fh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.fh_non_zero_reserved_field` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.frag_ignored` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.frag_invalid_length` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.frag_overlap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.frag_pkt_too_large` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.hopopts_only_padding` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.hopopts_unknown_opt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.icmpv4` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.ipv4_in_ipv6_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.ipv4_in_ipv6_wrong_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.ipv6_in_ipv6_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.ipv6_in_ipv6_wrong_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.rh_type_0` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.trunc_exthdr` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.trunc_pkt` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.unknown_next_header` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.wrong_ip_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ipv6.zero_len_padn` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `0` | 0 / 0 / 17 / 29 / 29 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ltnull` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ltnull.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ltnull.unsupported_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.mpls` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.mpls.bad_label_implicit_null` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.mpls.bad_label_reserved` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.mpls.bad_label_router_alert` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.mpls.header_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.mpls.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.mpls.unknown_payload_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.nsh` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.nsh.bad_header_length` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.nsh.header_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.nsh.reserved_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.nsh.unknown_payload` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.nsh.unsupported_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.nsh.unsupported_version` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ppp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ppp.ip4_pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ppp.ip6_pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ppp.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ppp.unsup_proto` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ppp.vju_pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.ppp.wrong_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.pppoe` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.pppoe.malformed_tags` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.pppoe.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.pppoe.wrong_code` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.sctp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.sctp.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.sll` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.sll.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.sll2` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.sll2.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.tcp.hlen_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.tcp.invalid_optlen` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.tcp.opt_duplicate` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.tcp.opt_invalid_len` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.tcp.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.udp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.udp.hlen_invalid` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.udp.hlen_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.udp.len_invalid` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.udp.pkt_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vlan` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vlan.header_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vlan.too_many_layers` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vlan.unknown_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vntag` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vntag.header_too_small` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vntag.unknown_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vxlan` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.decoder.event.vxlan.unknown_payload_type` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.geneve` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.gre` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.icmpv4` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 90 / 90 / 90 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.icmpv6` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `4` | 4 / 4 / 29 / 49 / 51 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ieee8021ah` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.invalid` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ipv4` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `1653` | 1653 / 1653 / 3694200 / 5633767 / 5851409 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ipv4_in_ipv4` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ipv4_in_ipv6` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ipv6` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `16` | 16 / 16 / 94 / 149 / 151 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ipv6_in_ipv4` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ipv6_in_ipv6` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.max_mac_addrs_dst` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.max_mac_addrs_src` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.max_pkt_size` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `1514` | 1514 / 1514 / 1514 / 1514 / 1514 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.mpls` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.nsh` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.null` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.pkts` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `1701` | 1701 / 1701 / 3694880 / 5634909 / 5852621 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.ppp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.pppoe` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.raw` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.sctp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.sll` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.sll2` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `1638` | 1638 / 1638 / 3693234 / 5632752 / 5850394 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.teredo` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.too_many_layers` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 6 | `27` | 27 / 27 / 924 / 996 / 996 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.unknown_ethertype` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.vlan` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.vlan_qinq` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.vlan_qinqinq` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.vntag` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.decoder.vxlan` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.defrag.ipv4` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.defrag.ipv4.fragments` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.ipv4.reassembled` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.ipv6` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.defrag.ipv6.fragments` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.ipv6.reassembled` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.max_frags_reached` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.max_trackers_reached` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `33554432` | 33554432 / 33554432 / 33554432 / 33554432 / 33554432 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.mgr` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.defrag.mgr.tracker_timeout` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.tracker_hard_reuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.tracker_soft_reuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.defrag.wrk` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.defrag.wrk.tracker_timeout` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.detect` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.detect.alert` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 10 | `0` | 0 / 0 / 122 / 171 / 183 | raw EVE / Wazuh | 0/0 |
| `stats.detect.alert_queue_overflow` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.detect.alerts_suppressed` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 465695 / 465797 / 465836 | raw EVE / Wazuh | 0/0 |
| `stats.detect.engines` | list=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `stats.detect.lua` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.detect.lua.blocked_function_errors` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.detect.lua.errors` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.detect.lua.instruction_limit_errors` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.detect.lua.memory_limit_errors` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.file_store` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.file_store.open_files` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.flow.active` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 5 | `1` | 1 / 1 / 2 / 10 / 12948 | raw EVE / Wazuh | 0/0 |
| `stats.flow.elephant` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.emerg_mode_entered` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.emerg_mode_over` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end` | dict=11 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.state` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.state.capture_bypassed` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.state.closed` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 141847 / 141912 / 141927 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.state.established` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 4 | `0` | 0 / 0 / 3 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.state.local_bypassed` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.state.new` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `15` | 15 / 15 / 663 / 688 / 690 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_liberal` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.close_wait` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.closed` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 141847 / 141912 / 141927 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.closing` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.established` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 4 | `0` | 0 / 0 / 2 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.fin_wait1` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.fin_wait2` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.last_ack` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.none` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.syn_recv` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.syn_sent` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.end.tcp_state.time_wait` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.get_used` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.get_used_eval` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.get_used_eval_busy` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.get_used_eval_reject` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.get_used_failed` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.icmpv4` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `stats.flow.icmpv6` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `4` | 4 / 4 / 14 / 21 / 23 | raw EVE / Wazuh | 0/0 |
| `stats.flow.memcap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `7154304` | 7154304 / 7154304 / 7487600 / 7595640 / 10818192 | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr.flows_checked` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `50` | 50 / 50 / 341566 / 341777 / 341814 | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr.flows_evicted` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `15` | 15 / 15 / 141709 / 141799 / 141816 | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr.flows_evicted_needs_work` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 140935 / 140971 / 140986 | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr.flows_notimeout` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `35` | 35 / 35 / 200737 / 200858 / 200878 | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr.flows_timeout` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `15` | 15 / 15 / 140829 / 140919 / 140936 | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr.full_hash_pass` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `79` | 79 / 79 / 1228 / 1951 / 2016 | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr.rows_maxlen` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `1` | 1 / 1 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `stats.flow.mgr.rows_per_sec` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `6553` | 6553 / 6553 / 6553 / 6553 / 6553 | raw EVE / Wazuh | 0/0 |
| `stats.flow.recycler` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 10 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.flow.recycler.queue_avg` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.recycler.queue_max` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `1` | 1 / 1 / 21 / 21 / 21 | raw EVE / Wazuh | 0/0 |
| `stats.flow.recycler.recycled` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 10 | `15` | 15 / 15 / 774 / 828 / 830 | raw EVE / Wazuh | 0/0 |
| `stats.flow.spare` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 9 | `9128` | 9128 / 9128 / 11054 / 11096 / 11096 | raw EVE / Wazuh | 0/0 |
| `stats.flow.tcp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `1` | 1 / 1 / 141857 / 141924 / 141940 | raw EVE / Wazuh | 0/0 |
| `stats.flow.tcp_reuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `0` | 0 / 0 / 2 / 2 / 2 | raw EVE / Wazuh | 0/0 |
| `stats.flow.total` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `16` | 16 / 16 / 142514 / 142605 / 142623 | raw EVE / Wazuh | 0/0 |
| `stats.flow.udp` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 6 | `11` | 11 / 11 / 642 / 659 / 659 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.flows_evicted` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `0` | 0 / 0 / 134155 / 134157 / 134157 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.flows_evicted_needs_work` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 141735 / 141772 / 141787 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.flows_evicted_pkt_inject` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 141761 / 141799 / 141814 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.flows_injected` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 140935 / 140971 / 140986 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.flows_injected_max` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 128 / 128 / 128 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.spare_sync` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 5 | `1` | 1 / 1 / 192 / 193 / 193 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.spare_sync_avg` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `98` | 98 / 98 / 98 / 98 / 100 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.spare_sync_empty` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow.wrk.spare_sync_incomplete` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `0` | 0 / 0 / 15 / 15 / 15 | raw EVE / Wazuh | 0/0 |
| `stats.flow_bypassed` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.flow_bypassed.bytes` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow_bypassed.closed` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow_bypassed.local_bytes` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow_bypassed.local_capture_bytes` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow_bypassed.local_capture_pkts` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow_bypassed.local_pkts` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.flow_bypassed.pkts` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.ftp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.ftp.memcap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.ftp.memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.host` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.host.memcap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `33554432` | 33554432 / 33554432 / 33554432 / 33554432 / 33554432 | raw EVE / Wazuh | 0/0 |
| `stats.host.memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `382144` | 382144 / 382144 / 382144 / 382144 / 382144 | raw EVE / Wazuh | 0/0 |
| `stats.http` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.http.byterange` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.http.byterange.memcap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `104857600` | 104857600 / 104857600 / 104857600 / 104857600 / 104857600 | raw EVE / Wazuh | 0/0 |
| `stats.http.byterange.memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `168384` | 168384 / 168384 / 168384 / 168384 / 168384 | raw EVE / Wazuh | 0/0 |
| `stats.http.memcap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.http.memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 0 / 0 / 336 | raw EVE / Wazuh | 0/0 |
| `stats.ippair` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.ippair.memcap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `16777216` | 16777216 / 16777216 / 16777216 / 16777216 / 16777216 | raw EVE / Wazuh | 0/0 |
| `stats.ippair.memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `398144` | 398144 / 398144 / 398144 / 398144 / 398144 | raw EVE / Wazuh | 0/0 |
| `stats.memcap` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.memcap.pressure` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `5` | 5 / 5 / 5 / 5 / 8 | raw EVE / Wazuh | 0/0 |
| `stats.memcap.pressure_max` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `5` | 5 / 5 / 8 / 8 / 8 | raw EVE / Wazuh | 0/0 |
| `stats.tcp` | dict=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `stats.tcp.ack_unseen_data` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `0` | 0 / 0 / 625 / 625 / 625 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.active_sessions` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 6 | `0` | 0 / 0 / 1 / 10 / 12947 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.insert_data_normal_fail` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.insert_data_overlap_fail` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.invalid_checksum` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `1245184` | 1245184 / 1245184 / 1278016 / 1315408 / 4070864 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.midstream_pickups` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.overlap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 3 | `0` | 0 / 0 / 4 / 4 / 41 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.overlap_diff_data` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.pkt_on_wrong_thread` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.pseudo` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 254 / 270 / 272 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.reassembly_gap` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.reassembly_memuse` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 10 | `229376` | 229376 / 229376 / 590624 / 1150120 / 1274840 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.rst` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `0` | 0 / 0 / 141708 / 141740 / 141757 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.segment_from_cache` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 19643 / 34853 / 36086 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.segment_from_pool` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 33011 / 48724 / 50861 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.segment_memcap_drop` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.sessions` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 141850 / 141916 / 141932 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.ssn_from_cache` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 110067 / 110110 / 110125 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.ssn_from_pool` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 8 | `0` | 0 / 0 / 31783 / 31806 / 31807 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.ssn_memcap_drop` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.stream_depth_reached` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 16 / 25 / 26 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.syn` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 141854 / 141920 / 141936 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.synack` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 11 | `0` | 0 / 0 / 162 / 224 / 240 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.urg` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 2 | `0` | 0 / 0 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `stats.tcp.urgent_oob_data` | int=11 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (0/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | raw EVE / Wazuh | 0/0 |
| `stats.uptime` | int=11 | Uptime sensor, giây | 0.00% (0/0/0) | 11 | `826` | 826 / 826 / 17996 / 45613 / 46269 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=11 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 11 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>tftp — 15 paths, 13/13 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dest_ip` | str=13 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=13 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `69` | 69 / 69 / 69 / 69 / 69 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=13 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=13 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 13 | `59508510645055` | 59508510645055 / 59508510645055 / 1008988134551764 / 1655794797390014 / 2171203595425216 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=13 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=13 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=13 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=13 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=13 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=13 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 13 | `38771` | 38771 / 38771 / 38783 / 56470 / 56472 | raw EVE / Wazuh | 0/0 |
| `tftp` | dict=13 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `tftp.file` | str=13 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 | raw EVE / Wazuh | 0/0 |
| `tftp.mode` | str=13 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `tftp.packet` | str=13 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=13 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 13 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>tls — 21 paths, 38/38 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dest_ip` | str=38 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `dest_port` | int=38 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `443` | 443 / 443 / 443 / 443 / 443 | raw EVE / Wazuh | 0/0 |
| `event_type` | str=38 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `flow_id` | int=38 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 38 | `27376769249969` | 27376769249969 / 40978227596307 / 1289836665568649 / 2191292666970921 / 2226215159084649 | raw EVE / Wazuh | 0/0 |
| `in_iface` | str=38 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `ip_v` | int=38 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `pkt_src` | str=38 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `proto` | str=38 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `src_ip` | str=38 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `src_port` | int=38 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 38 | `33418` | 33418 / 33910 / 45780 / 57630 / 58746 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=38 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 38 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `tls` | dict=38 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `tls.ja3` | dict=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `tls.ja3.hash` | str=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 32 / 32 / 32 / 32 / 32 | raw EVE / Wazuh | 0/0 |
| `tls.ja3.string` | str=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 171 / 171 / 171 / 171 / 171 | raw EVE / Wazuh | 0/0 |
| `tls.ja3s` | dict=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `tls.ja3s.hash` | str=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 32 / 32 / 32 / 32 / 32 | raw EVE / Wazuh | 0/0 |
| `tls.ja3s.string` | str=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 14 / 14 / 14 / 14 / 14 | raw EVE / Wazuh | 0/0 |
| `tls.ja4` | str=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 36 / 36 / 36 / 36 / 36 | raw EVE / Wazuh | 0/0 |
| `tls.sni` | str=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 18 / 18 / 18 / 18 / 18 | raw EVE / Wazuh | 0/0 |
| `tls.version` | str=38 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (0/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>wazuh/sshd — 44 paths, 788/788 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `agent` | dict=788 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `agent.id` | str=788 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `agent.ip` | str=788 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `agent.name` | str=788 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `data` | dict=728 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 7.61% (60/0/0) | 56 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.dstuser` | str=724 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 8.12% (64/0/0) | 2 | `<redacted>` | 6 / 6 / 6 / 6 / 16 | raw EVE / Wazuh | 0/0 |
| `data.euid` | str=102 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 87.06% (686/0/0) | 1 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.srcip` | str=720 | Địa chỉ endpoint; metadata | 8.63% (68/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `data.srcport` | str=534 | Cổng L4; miền 0..65535 | 32.23% (254/0/0) | 50 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `data.srcuser` | str=2 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.75% (786/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `data.tty` | str=102 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 87.06% (686/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `data.uid` | str=106 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 86.55% (682/0/0) | 1 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `decoder` | dict=788 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 4 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `decoder.name` | str=788 | Metadata envelope Wazuh | 0.00% (0/0/0) | 2 | `<redacted>` | 3 / 3 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `decoder.parent` | str=626 | Metadata envelope Wazuh | 20.56% (162/0/0) | 2 | `<redacted>` | 3 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `full_log` | str=788 | Văn bản nguồn; có thể chứa nội dung nhạy cảm | 0.00% (0/0/0) | 788 | `<redacted>` | 106 / 113 / 113 / 166 / 166 | raw EVE / Wazuh | 0/0 |
| `id` | str=788 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 788 | `<redacted>` | 17 / 17 / 17 / 17 / 17 | raw EVE / Wazuh | 0/0 |
| `location` | str=788 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `<redacted>` | 8 / 8 / 17 / 17 / 17 | raw EVE / Wazuh | 0/0 |
| `manager` | dict=788 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `manager.name` | str=788 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `predecoder` | dict=788 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 214 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `predecoder.hostname` | str=788 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `predecoder.program_name` | str=788 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `predecoder.timestamp` | str=788 | Metadata envelope Wazuh | 0.00% (0/0/0) | 214 | `<redacted>` | 15 / 15 / 15 / 15 / 15 | raw EVE / Wazuh | 0/0 |
| `previous_output` | str=83 | Văn bản nguồn; có thể chứa nội dung nhạy cảm | 89.47% (705/0/0) | 82 | `<redacted>` | 797 / 797 / 797 / 1723 / 1725 | raw EVE / Wazuh | 0/0 |
| `rule` | dict=788 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 730 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `rule.description` | str=788 | Metadata rule Wazuh | 0.00% (0/0/0) | 12 | `<redacted>` | 23 / 23 / 28 / 72 / 109 | raw EVE / Wazuh | 0/0 |
| `rule.firedtimes` | int=788 | Số đếm liên quan rule; scope/chu kỳ reset cần kiểm | 0.00% (0/0/0) | 376 | `1` | 1 / 4 / 56 / 339 / 376 | raw EVE / Wazuh | 0/0 |
| `rule.frequency` | int=29 | Số đếm liên quan rule; scope/chu kỳ reset cần kiểm | 96.32% (759/0/0) | 3 | `2` | 2 / 2 / 12 / 12 / 12 | raw EVE / Wazuh | 0/0 |
| `rule.gdpr` | list=669 | Metadata rule Wazuh | 15.10% (119/0/0) | 2 | `[...]` | 1 / 2 / 2 / 2 / 2 | raw EVE / Wazuh | 0/0 |
| `rule.gpg13` | list=726 | Metadata rule Wazuh | 7.87% (62/0/0) | 4 | `[...]` | 1 / 1 / 1 / 1 / 2 | raw EVE / Wazuh | 0/0 |
| `rule.groups` | list=788 | Metadata rule Wazuh | 0.00% (0/0/0) | 10 | `[...]` | 2 / 3 / 3 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `rule.hipaa` | list=669 | Metadata rule Wazuh | 15.10% (119/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `rule.id` | str=788 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 12 | `<redacted>` | 4 / 4 / 4 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `rule.level` | int=788 | Mức do producer/rule gán; ordinal theo nguồn | 0.00% (0/0/0) | 6 | `3` | 3 / 5 / 5 / 12 / 14 | raw EVE / Wazuh | 0/0 |
| `rule.mail` | bool=788 | Metadata rule Wazuh | 0.00% (0/0/0) | 2 | — | — | raw EVE / Wazuh | 0/0 |
| `rule.mitre` | dict=724 | Metadata rule Wazuh | 8.12% (64/0/0) | 5 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `rule.mitre.id` | list=724 | Định danh theo nguồn và namespace; metadata | 8.12% (64/0/0) | 5 | `[...]` | 1 / 1 / 2 / 2 / 2 | raw EVE / Wazuh | 0/0 |
| `rule.mitre.tactic` | list=724 | Metadata rule Wazuh | 8.12% (64/0/0) | 4 | `[...]` | 1 / 1 / 2 / 2 / 5 | raw EVE / Wazuh | 0/0 |
| `rule.mitre.technique` | list=724 | Metadata rule Wazuh | 8.12% (64/0/0) | 5 | `[...]` | 1 / 1 / 2 / 2 / 2 | raw EVE / Wazuh | 0/0 |
| `rule.nist_800_53` | list=669 | Metadata rule Wazuh | 15.10% (119/0/0) | 3 | `[...]` | 2 / 2 / 2 / 2 / 3 | raw EVE / Wazuh | 0/0 |
| `rule.pci_dss` | list=669 | Metadata rule Wazuh | 15.10% (119/0/0) | 4 | `[...]` | 1 / 2 / 2 / 2 / 3 | raw EVE / Wazuh | 0/0 |
| `rule.tsc` | list=669 | Metadata rule Wazuh | 15.10% (119/0/0) | 2 | `[...]` | 3 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=788 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 255 | `<redacted>` | 28 / 28 / 28 / 28 / 28 | raw EVE / Wazuh | 0/0 |

</details>

<details>
<summary>wazuh/suricata — 88 paths, 146/146 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `agent` | dict=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `agent.id` | str=146 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `agent.ip` | str=146 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `agent.name` | str=146 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `data` | dict=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 146 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.alert` | dict=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 8 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.alert.action` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `data.alert.category` | str=35 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 76.03% (111/0/0) | 3 | `<redacted>` | 27 / 29 / 29 / 29 / 31 | raw EVE / Wazuh | 0/0 |
| `data.alert.gid` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.metadata` | dict=70 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 52.05% (76/0/0) | 4 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.alert.metadata.confidence` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (145/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.metadata.created_at` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (145/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.metadata.mitre` | list=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 74.66% (109/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.metadata.mitre_technique` | list=32 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 78.08% (114/0/0) | 2 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.metadata.signature_severity` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (145/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.metadata.tag` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (145/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.metadata.updated_at` | list=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (145/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.rev` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 3 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.severity` | str=146 | Mức do producer/rule gán; ordinal theo nguồn | 0.00% (0/0/0) | 3 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.alert.signature` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 8 | `<redacted>` | 28 / 34 / 34 / 57 / 57 | raw EVE / Wazuh | 0/0 |
| `data.alert.signature_id` | str=146 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 8 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `data.app_proto` | str=70 | Enum lớp ứng dụng, giao vận hoặc subtype event | 52.05% (76/0/0) | 3 | `<redacted>` | 3 / 3 / 4 / 4 / 6 | raw EVE / Wazuh | 0/0 |
| `data.dest_ip` | str=146 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `data.dest_port` | str=142 | Cổng L4; miền 0..65535 | 2.74% (4/0/0) | 75 | `<redacted>` | 2 / 3 / 4 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `data.direction` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `data.event_type` | str=146 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `data.flow` | dict=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 137 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.flow.bytes_toclient` | str=146 | Byte; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 4 | `<redacted>` | 1 / 1 / 1 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `data.flow.bytes_toserver` | str=146 | Byte; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 7 | `<redacted>` | 2 / 2 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `data.flow.dest_ip` | str=146 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `data.flow.dest_port` | str=142 | Cổng L4; miền 0..65535 | 2.74% (4/0/0) | 75 | `<redacted>` | 2 / 3 / 4 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `data.flow.pkts_toclient` | str=146 | Packet; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 3 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.flow.pkts_toserver` | str=146 | Packet; hướng theo hậu tố toserver/toclient | 0.00% (0/0/0) | 3 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.flow.src_ip` | str=146 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `data.flow.src_port` | str=142 | Cổng L4; miền 0..65535 | 2.74% (4/0/0) | 133 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `data.flow.start` | str=146 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 135 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `data.flow_id` | str=146 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 135 | `<redacted>` | 21 / 21 / 23 / 23 / 23 | raw EVE / Wazuh | 0/0 |
| `data.http` | dict=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 74.66% (109/0/0) | 5 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.http.hostname` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.66% (109/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `data.http.http_content_type` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.66% (109/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `data.http.http_method` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.66% (109/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `data.http.http_port` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.66% (109/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `data.http.http_user_agent` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.66% (109/0/0) | 1 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `data.http.length` | str=37 | Độ dài ứng dụng hoặc tệp, byte | 74.66% (109/0/0) | 1 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.http.protocol` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.66% (109/0/0) | 1 | `<redacted>` | 8 / 8 / 8 / 8 / 8 | raw EVE / Wazuh | 0/0 |
| `data.http.status` | str=37 | Mã trạng thái HTTP | 74.66% (109/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | raw EVE / Wazuh | 0/0 |
| `data.http.url` | str=37 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 74.66% (109/0/0) | 5 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | raw EVE / Wazuh | 0/0 |
| `data.icmp_code` | str=4 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 97.26% (142/0/0) | 2 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.icmp_type` | str=4 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 97.26% (142/0/0) | 2 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.in_iface` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `data.ip_v` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `data.pkt_src` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | raw EVE / Wazuh | 0/0 |
| `data.proto` | str=146 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 3 | `<redacted>` | 3 / 3 / 3 / 3 / 4 | raw EVE / Wazuh | 0/0 |
| `data.src_ip` | str=146 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `data.src_port` | str=142 | Cổng L4; miền 0..65535 | 2.74% (4/0/0) | 133 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | raw EVE / Wazuh | 0/0 |
| `data.tc_progress` | str=69 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 52.74% (77/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 21 / 21 | raw EVE / Wazuh | 0/0 |
| `data.timestamp` | str=146 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 137 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | raw EVE / Wazuh | 0/0 |
| `data.tls` | dict=32 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 78.08% (114/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.tls.ja3` | dict=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.tls.ja3.hash` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `<redacted>` | 32 / 32 / 32 / 32 / 32 | raw EVE / Wazuh | 0/0 |
| `data.tls.ja3.string` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `<redacted>` | 171 / 171 / 171 / 171 / 171 | raw EVE / Wazuh | 0/0 |
| `data.tls.ja3s` | dict=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `data.tls.ja3s.hash` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `<redacted>` | 32 / 32 / 32 / 32 / 32 | raw EVE / Wazuh | 0/0 |
| `data.tls.ja3s.string` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `<redacted>` | 14 / 14 / 14 / 14 / 14 | raw EVE / Wazuh | 0/0 |
| `data.tls.ja4` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `<redacted>` | 36 / 36 / 36 / 36 / 36 | raw EVE / Wazuh | 0/0 |
| `data.tls.sni` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `<redacted>` | 18 / 18 / 18 / 18 / 18 | raw EVE / Wazuh | 0/0 |
| `data.tls.version` | str=32 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.08% (114/0/0) | 1 | `<redacted>` | 7 / 7 / 7 / 7 / 7 | raw EVE / Wazuh | 0/0 |
| `data.ts_progress` | str=69 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 52.74% (77/0/0) | 2 | `<redacted>` | 16 / 16 / 16 / 17 / 17 | raw EVE / Wazuh | 0/0 |
| `data.tx_id` | str=69 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 52.74% (77/0/0) | 1 | `<redacted>` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `decoder` | dict=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `decoder.name` | str=146 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | raw EVE / Wazuh | 0/0 |
| `full_log` | str=143 | Văn bản nguồn; có thể chứa nội dung nhạy cảm | 2.05% (3/0/0) | 143 | `<redacted>` | 590 / 622 / 629 / 1231 / 1236 | raw EVE / Wazuh | 0/0 |
| `id` | str=146 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 146 | `<redacted>` | 16 / 16 / 17 / 17 / 17 | raw EVE / Wazuh | 0/0 |
| `location` | str=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 26 / 26 / 26 / 26 / 26 | raw EVE / Wazuh | 0/0 |
| `manager` | dict=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `manager.name` | str=146 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | raw EVE / Wazuh | 0/0 |
| `rule` | dict=146 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 126 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `rule.description` | str=146 | Metadata rule Wazuh | 0.00% (0/0/0) | 7 | `<redacted>` | 46 / 49 / 49 / 64 / 69 | raw EVE / Wazuh | 0/0 |
| `rule.firedtimes` | int=146 | Số đếm liên quan rule; scope/chu kỳ reset cần kiểm | 0.00% (0/0/0) | 80 | `1` | 1 / 2 / 20 / 72 / 80 | raw EVE / Wazuh | 0/0 |
| `rule.groups` | list=146 | Metadata rule Wazuh | 0.00% (0/0/0) | 6 | `[...]` | 2 / 4 / 5 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `rule.id` | str=146 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 6 | `<redacted>` | 5 / 6 / 6 / 6 / 6 | raw EVE / Wazuh | 0/0 |
| `rule.level` | int=146 | Mức do producer/rule gán; ordinal theo nguồn | 0.00% (0/0/0) | 5 | `3` | 3 / 10 / 10 / 14 / 14 | raw EVE / Wazuh | 0/0 |
| `rule.mail` | bool=146 | Metadata rule Wazuh | 0.00% (0/0/0) | 2 | — | — | raw EVE / Wazuh | 0/0 |
| `rule.mitre` | dict=143 | Metadata rule Wazuh | 2.05% (3/0/0) | 5 | `{...}` | — | raw EVE / Wazuh | 0/0 |
| `rule.mitre.id` | list=143 | Định danh theo nguồn và namespace; metadata | 2.05% (3/0/0) | 5 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `rule.mitre.tactic` | list=143 | Metadata rule Wazuh | 2.05% (3/0/0) | 3 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `rule.mitre.technique` | list=143 | Metadata rule Wazuh | 2.05% (3/0/0) | 5 | `[...]` | 1 / 1 / 1 / 1 / 1 | raw EVE / Wazuh | 0/0 |
| `timestamp` | str=146 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 143 | `<redacted>` | 28 / 28 / 28 / 28 / 28 | raw EVE / Wazuh | 0/0 |

</details>

### snapshot phần đọc trực tiếp

Số trường quan sát hoặc đi vào profile theo subtype: alert=66, anomaly=17, dhcp=17, dns=29, fileinfo=29, flow=45, http=22, mdns=21, snmp=17, ssh=18, stats=599, tftp=15, tls=22, wazuh/other=49, wazuh/sshd=44, wazuh/suricata=88.

<details>
<summary>alert — 2 paths, 607/607 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `alert.metadata.mitre_tactic` | list=18 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 97.03% (589/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | snapshot phần đọc trực tiếp | 0/0 |
| `metadata` | dict=19 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 100.00% (588/0/19) | 1 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |

</details>

<details>
<summary>dhcp — 17 paths, 3/3 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dest_ip` | str=3 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 14 / 14 / 14 / 14 / 14 | snapshot phần đọc trực tiếp | 0/0 |
| `dest_port` | int=3 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `68` | 68 / 68 / 68 / 68 / 68 | snapshot phần đọc trực tiếp | 0/0 |
| `dhcp` | dict=3 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 3 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `dhcp.assigned_ip` | str=3 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 14 / 14 / 14 / 14 / 14 | snapshot phần đọc trực tiếp | 0/0 |
| `dhcp.client_mac` | str=3 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 17 / 17 / 17 / 17 / 17 | snapshot phần đọc trực tiếp | 0/0 |
| `dhcp.dhcp_type` | str=3 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | snapshot phần đọc trực tiếp | 0/0 |
| `dhcp.id` | int=3 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 3 | `1788294033` | 1788294033 / 1788294033 / 3308235904 / 3308235904 / 3443267427 | snapshot phần đọc trực tiếp | 0/0 |
| `dhcp.type` | str=3 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | snapshot phần đọc trực tiếp | 0/0 |
| `event_type` | str=3 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 4 / 4 / 4 / 4 / 4 | snapshot phần đọc trực tiếp | 0/0 |
| `flow_id` | int=3 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 3 | `315982207326412` | 315982207326412 / 315982207326412 / 427100802044574 / 427100802044574 / 1400988931379870 | snapshot phần đọc trực tiếp | 0/0 |
| `in_iface` | str=3 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | snapshot phần đọc trực tiếp | 0/0 |
| `ip_v` | int=3 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | snapshot phần đọc trực tiếp | 0/0 |
| `pkt_src` | str=3 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 | snapshot phần đọc trực tiếp | 0/0 |
| `proto` | str=3 | Enum lớp ứng dụng, giao vận hoặc subtype event | 0.00% (0/0/0) | 1 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | snapshot phần đọc trực tiếp | 0/0 |
| `src_ip` | str=3 | Địa chỉ endpoint; metadata | 0.00% (0/0/0) | 1 | `<redacted>` | 14 / 14 / 14 / 14 / 14 | snapshot phần đọc trực tiếp | 0/0 |
| `src_port` | int=3 | Cổng L4; miền 0..65535 | 0.00% (0/0/0) | 1 | `67` | 67 / 67 / 67 / 67 / 67 | snapshot phần đọc trực tiếp | 0/0 |
| `timestamp` | str=3 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 3 | `<redacted>` | 31 / 31 / 31 / 31 / 31 | snapshot phần đọc trực tiếp | 0/0 |

</details>

<details>
<summary>dns — 8 paths, 75/75 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `dns.answers` | list=29 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (46/0/0) | 25 | `[...]` | 3 / 3 / 6 / 6 / 6 | snapshot phần đọc trực tiếp | 0/0 |
| `dns.authorities` | list=29 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (46/0/0) | 8 | `[...]` | 1 / 1 / 3 / 3 / 3 | snapshot phần đọc trực tiếp | 0/0 |
| `dns.grouped` | dict=29 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (46/0/0) | 25 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `dns.grouped.A` | list=11 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 85.33% (64/0/0) | 10 | `[...]` | 3 / 3 / 6 / 6 / 6 | snapshot phần đọc trực tiếp | 0/0 |
| `dns.grouped.AAAA` | list=18 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 76.00% (57/0/0) | 15 | `[...]` | 1 / 1 / 6 / 6 / 6 | snapshot phần đọc trực tiếp | 0/0 |
| `dns.grouped.CNAME` | list=2 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 97.33% (73/0/0) | 1 | `[...]` | 2 / 2 / 2 / 2 / 2 | snapshot phần đọc trực tiếp | 0/0 |
| `dns.qr` | bool=34 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 54.67% (41/0/0) | 1 | — | — | snapshot phần đọc trực tiếp | 0/0 |
| `dns.ra` | bool=34 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 54.67% (41/0/0) | 1 | — | — | snapshot phần đọc trực tiếp | 0/0 |

</details>

<details>
<summary>flow — 4 paths, 154,380/154,380 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `metadata.flowints` | dict=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 100.00% (154379/0/0) | 1 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `metadata.flowints.tcp.retransmission.count` | int=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 100.00% (154379/0/0) | 1 | `4` | 4 / 4 / 4 / 4 / 4 | snapshot phần đọc trực tiếp | 0/0 |
| `response_icmp_code` | int=28 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.98% (154352/0/0) | 1 | `0` | 0 / 0 / 0 / 0 / 0 | snapshot phần đọc trực tiếp | 0/0 |
| `response_icmp_type` | int=28 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.98% (154352/0/0) | 3 | `0` | 0 / 0 / 0 / 8 / 14 | snapshot phần đọc trực tiếp | 0/0 |

</details>

<details>
<summary>mdns — 2 paths, 16,469/16,469 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mdns.additionals` | list=40 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 99.76% (16429/0/0) | 10 | `[...]` | 1 / 1 / 1 / 1 / 1 | snapshot phần đọc trực tiếp | 0/0 |
| `mdns.answers` | list=5499 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 66.61% (10970/0/0) | 31 | `[...]` | 1 / 1 / 2 / 2 / 4 | snapshot phần đọc trực tiếp | 0/0 |

</details>

<details>
<summary>tls — 1 paths, 214/214 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `tls.client_alpns` | list=1 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 99.53% (213/0/0) | 1 | `[...]` | 2 / 2 / 2 / 2 / 2 | snapshot phần đọc trực tiếp | 0/0 |

</details>

<details>
<summary>wazuh/other — 49 paths, 174/174 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `agent` | dict=174 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 2 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `agent.id` | str=174 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 2 | `<redacted>` | 3 / 3 / 3 / 3 / 3 | snapshot phần đọc trực tiếp | 0/0 |
| `agent.ip` | str=172 | Metadata envelope Wazuh | 1.15% (2/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | snapshot phần đọc trực tiếp | 0/0 |
| `agent.name` | str=174 | Metadata envelope Wazuh | 0.00% (0/0/0) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | snapshot phần đọc trực tiếp | 0/0 |
| `data` | dict=172 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 1.15% (2/0/0) | 53 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `data.arch` | str=22 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 87.36% (152/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | snapshot phần đọc trực tiếp | 0/0 |
| `data.command` | str=43 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 75.29% (131/0/0) | 23 | `<redacted>` | 28 / 30 / 43 / 135 / 135 | snapshot phần đọc trực tiếp | 0/0 |
| `data.dpkg_status` | str=22 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 87.36% (152/0/0) | 3 | `<redacted>` | 7 / 7 / 16 / 22 / 22 | snapshot phần đọc trực tiếp | 0/0 |
| `data.dstuser` | str=135 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 22.41% (39/0/0) | 5 | `<redacted>` | 4 / 4 / 4 / 14 / 16 | snapshot phần đọc trực tiếp | 0/0 |
| `data.extra_data` | str=7 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 95.98% (167/0/0) | 1 | `<redacted>` | 18 / 18 / 18 / 18 / 18 | snapshot phần đọc trực tiếp | 0/0 |
| `data.file` | str=8 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 95.40% (166/0/0) | 2 | `<redacted>` | 9 / 9 / 9 / 13 / 13 | snapshot phần đọc trực tiếp | 0/0 |
| `data.package` | str=22 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 87.36% (152/0/0) | 8 | `<redacted>` | 6 / 6 / 10 / 21 / 21 | snapshot phần đọc trực tiếp | 0/0 |
| `data.pwd` | str=43 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 75.29% (131/0/0) | 2 | `<redacted>` | 12 / 12 / 20 / 20 / 20 | snapshot phần đọc trực tiếp | 0/0 |
| `data.srcuser` | str=43 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 75.29% (131/0/0) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 | snapshot phần đọc trực tiếp | 0/0 |
| `data.title` | str=8 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 95.40% (166/0/0) | 1 | `<redacted>` | 34 / 34 / 34 / 34 / 34 | snapshot phần đọc trực tiếp | 0/0 |
| `data.tty` | str=43 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 75.29% (131/0/0) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 | snapshot phần đọc trực tiếp | 0/0 |
| `data.uid` | str=45 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 74.14% (129/0/0) | 2 | `<redacted>` | 1 / 4 / 4 / 4 / 4 | snapshot phần đọc trực tiếp | 0/0 |
| `data.version` | str=22 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 87.36% (152/0/0) | 7 | `<redacted>` | 6 / 6 / 14 / 26 / 26 | snapshot phần đọc trực tiếp | 0/0 |
| `decoder` | dict=174 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 6 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `decoder.ftscomment` | str=43 | Metadata envelope Wazuh | 75.29% (131/0/0) | 1 | `<redacted>` | 41 / 41 / 41 / 41 / 41 | snapshot phần đọc trực tiếp | 0/0 |
| `decoder.name` | str=174 | Metadata envelope Wazuh | 0.00% (0/0/0) | 5 | `<redacted>` | 3 / 3 / 3 / 12 / 12 | snapshot phần đọc trực tiếp | 0/0 |
| `decoder.parent` | str=142 | Metadata envelope Wazuh | 18.39% (32/0/0) | 3 | `<redacted>` | 3 / 3 / 3 / 4 / 5 | snapshot phần đọc trực tiếp | 0/0 |
| `full_log` | str=174 | Văn bản nguồn; có thể chứa nội dung nhạy cảm | 0.00% (0/0/0) | 161 | `<redacted>` | 23 / 43 / 118 / 245 / 252 | snapshot phần đọc trực tiếp | 0/0 |
| `id` | str=174 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 174 | `<redacted>` | 12 / 15 / 17 / 17 / 17 | snapshot phần đọc trực tiếp | 0/0 |
| `location` | str=174 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 7 | `<redacted>` | 8 / 8 / 17 / 17 / 17 | snapshot phần đọc trực tiếp | 0/0 |
| `manager` | dict=174 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 1 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `manager.name` | str=174 | Metadata envelope Wazuh | 0.00% (0/0/0) | 1 | `<redacted>` | 13 / 13 / 13 / 13 / 13 | snapshot phần đọc trực tiếp | 0/0 |
| `predecoder` | dict=135 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 22.41% (39/0/0) | 56 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `predecoder.hostname` | str=135 | Metadata envelope Wazuh | 22.41% (39/0/0) | 1 | `<redacted>` | 22 / 22 / 22 / 22 / 22 | snapshot phần đọc trực tiếp | 0/0 |
| `predecoder.program_name` | str=135 | Metadata envelope Wazuh | 22.41% (39/0/0) | 2 | `<redacted>` | 4 / 4 / 4 / 4 / 7 | snapshot phần đọc trực tiếp | 0/0 |
| `predecoder.timestamp` | str=135 | Metadata envelope Wazuh | 22.41% (39/0/0) | 56 | `<redacted>` | 15 / 15 / 15 / 15 / 15 | snapshot phần đọc trực tiếp | 0/0 |
| `rule` | dict=174 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 0.00% (0/0/0) | 107 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `rule.description` | str=174 | Metadata rule Wazuh | 0.00% (0/0/0) | 12 | `<redacted>` | 20 / 21 / 26 / 47 / 47 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.firedtimes` | int=174 | Số đếm liên quan rule; scope/chu kỳ reset cần kiểm | 0.00% (0/0/0) | 28 | `1` | 1 / 1 / 5 / 22 / 28 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.gdpr` | list=173 | Metadata rule Wazuh | 0.57% (1/0/0) | 2 | `[...]` | 1 / 1 / 1 / 1 / 1 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.gpg13` | list=165 | Metadata rule Wazuh | 5.17% (9/0/0) | 4 | `[...]` | 1 / 1 / 2 / 3 / 3 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.groups` | list=174 | Metadata rule Wazuh | 0.00% (0/0/0) | 7 | `[...]` | 1 / 1 / 2 / 3 / 3 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.hipaa` | list=159 | Metadata rule Wazuh | 8.62% (15/0/0) | 1 | `[...]` | 1 / 1 / 1 / 1 / 1 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.id` | str=174 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 12 | `<redacted>` | 3 / 3 / 4 / 4 / 4 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.level` | int=174 | Mức do producer/rule gán; ordinal theo nguồn | 0.00% (0/0/0) | 3 | `3` | 3 / 3 / 3 / 7 / 7 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.mail` | bool=174 | Metadata rule Wazuh | 0.00% (0/0/0) | 1 | — | — | snapshot phần đọc trực tiếp | 0/0 |
| `rule.mitre` | dict=91 | Metadata rule Wazuh | 47.70% (83/0/0) | 3 | `{...}` | — | snapshot phần đọc trực tiếp | 0/0 |
| `rule.mitre.id` | list=91 | Định danh theo nguồn và namespace; metadata | 47.70% (83/0/0) | 3 | `[...]` | 1 / 1 / 1 / 1 / 1 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.mitre.tactic` | list=91 | Metadata rule Wazuh | 47.70% (83/0/0) | 3 | `[...]` | 1 / 2 / 2 / 4 / 4 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.mitre.technique` | list=91 | Metadata rule Wazuh | 47.70% (83/0/0) | 3 | `[...]` | 1 / 1 / 1 / 1 / 1 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.nist_800_53` | list=159 | Metadata rule Wazuh | 8.62% (15/0/0) | 5 | `[...]` | 1 / 1 / 2 / 3 / 3 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.pci_dss` | list=173 | Metadata rule Wazuh | 0.57% (1/0/0) | 5 | `[...]` | 1 / 1 / 1 / 2 / 2 | snapshot phần đọc trực tiếp | 0/0 |
| `rule.tsc` | list=165 | Metadata rule Wazuh | 5.17% (9/0/0) | 5 | `[...]` | 2 / 3 / 3 / 4 / 4 | snapshot phần đọc trực tiếp | 0/0 |
| `timestamp` | str=174 | Thời gian; offset và producer tùy path | 0.00% (0/0/0) | 96 | `<redacted>` | 28 / 28 / 28 / 28 / 28 | snapshot phần đọc trực tiếp | 0/0 |

</details>

### raw Wazuh full_log

Số trường quan sát hoặc đi vào profile theo subtype: alert=59.

<details>
<summary>alert — 1 paths, 143/143 records profiled</summary>

| Field | Dtype=count | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Min/p05/p50/p95/Max | Source | NaN/Inf |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `flow_id` | float=12, int=131 | Định danh theo nguồn và namespace; metadata | 0.00% (0/0/0) | 134 | `37306840830295` | 37306840830295 / 59450470464272 / 1104501742844412 / 2039235874117401 / 2246691235919160.0 | raw Wazuh full_log | 0/0 |

</details>

### Metadata ground truth và run manifest

| Field | Dtype | Meaning/unit | Missing% (abs/null/empty) | Cardinality | Example | Source |
| --- | --- | --- | --- | --- | --- | --- |
| `end_utc` | str=20 | Kết thúc hoạt động UTC (exclusive) | 0.00% (0/0/0) | 20 | <đã che> | `ground_truth.csv` |
| `episode_id` | str=20 | ID annotation; nhóm episode | 0.00% (0/0/0) | 20 | <đã che> | `ground_truth.csv` |
| `evidence` | str=20 | Tham chiếu bằng chứng | 0.00% (0/0/0) | 20 | <đã che> | `ground_truth.csv` |
| `host` | str=20 | Host annotation | 0.00% (0/0/0) | 1 | <đã che> | `ground_truth.csv` |
| `kind` | str=20 | Nhãn cấp episode | 0.00% (0/0/0) | 1 | `attack` | `ground_truth.csv` |
| `run_id` | str=20 | ID phiên khai báo | 0.00% (0/0/0) | 20 | <đã che> | `ground_truth.csv` |
| `scenario` | str=20 | Tên kịch bản | 0.00% (0/0/0) | 4 | `network_service_scanning` | `ground_truth.csv` |
| `start_utc` | str=20 | Bắt đầu hoạt động UTC | 0.00% (0/0/0) | 20 | <đã che> | `ground_truth.csv` |
| `success` | str=20 | Kết quả được khai báo | 0.00% (0/0/0) | 2 | `no` | `ground_truth.csv` |
| `agent_id` | str=20 | ID agent | 0.00% (0/0/0) | 1 | <đã che> | `run.json` |
| `attacker` | str=20 | Endpoint mô phỏng | 0.00% (0/0/0) | 1 | <đã che> | `run.json` |
| `c2_endpoint` | str=10 | Đường dẫn dịch vụ lab | 50.00% (10/0/0) | 2 | <đã che> | `run.json` |
| `c2_server` | str=10 | Endpoint dịch vụ lab | 50.00% (10/0/0) | 2 | <đã che> | `run.json` |
| `collect_end_utc` | str=20 | Kết thúc thu UTC (exclusive), riêng R105 placeholder | 0.00% (0/0/0) | 20 | `THAY_COLLECT_END` (invalid) | `run.json` |
| `duration_sec` | int=10 | Thời lượng khai báo, giây | 50.00% (10/0/0) | 8 | <đã che> | `run.json` |
| `end_utc` | str=20 | Kết thúc hoạt động UTC (exclusive) | 0.00% (0/0/0) | 20 | <đã che> | `run.json` |
| `interval_sec` | int=10 | Khoảng cách khai báo, giây | 50.00% (10/0/0) | 6 | <đã che> | `run.json` |
| `jitter` | bool=5 | Thiết lập biến thiên, kiểm kiểu theo manifest | 75.00% (15/0/0) | 2 | <đã che> | `run.json` |
| `jitter_pct` | float=5 | Biến thiên, phần trăm | 75.00% (15/0/0) | 2 | <đã che> | `run.json` |
| `jitter_sec` | int=1 | Biến thiên, giây | 95.00% (19/0/0) | 1 | <đã che> | `run.json` |
| `notes` | str=20 | Ghi chú mô tả | 25.00% (0/0/5) | 14 | <đã che> | `run.json` |
| `run_id` | str=20 | ID phiên khai báo | 0.00% (0/0/0) | 20 | <đã che> | `run.json` |
| `scenario` | str=20 | Tên kịch bản | 0.00% (0/0/0) | 4 | `network_service_scanning` | `run.json` |
| `start_utc` | str=20 | Bắt đầu hoạt động UTC | 0.00% (0/0/0) | 20 | <đã che> | `run.json` |
| `target` | str=20 | Endpoint đối tượng | 0.00% (0/0/0) | 1 | <đã che> | `run.json` |
| `tool` | str=20 | Định danh công cụ lab | 0.00% (0/0/0) | 20 | <đã che> | `run.json` |
| `wordlist_lines` | int=5 | Số dòng cấu hình | 75.00% (15/0/0) | 5 | <đã che> | `run.json` |

### Path trong phần tử mảng

`[]` nghĩa một phần tử trong mảng. N là số record cùng subtype; một record có thể có nhiều phần tử. Missing% ở đây là record không có path phần tử, không đồng nghĩa thiếu trường mảng mẹ. Path mảng được lấy từ profiler trên. Không hiển thị nội dung phần tử chuỗi.

<details>
<summary>embedded_eve — 2 path phần tử</summary>

| Subtype | Field | Dtype=count | Meaning/unit | Missing% (present/N) | Cardinality | Example | Min/p05/p50/p95/Max |
| --- | --- | --- | --- | --- | --- | --- | --- |
| alert | `alert.metadata.mitre[]` | str=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 74.13% (37/143) | 1 | `<redacted>` | 19 / 19 / 19 / 19 / 19 |
| alert | `alert.metadata.mitre_technique[]` | str=32 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 77.62% (32/143) | 2 | `<redacted>` | 9 / 9 / 9 / 9 / 9 |

</details>

<details>
<summary>raw — 48 path phần tử</summary>

| Subtype | Field | Dtype=count | Meaning/unit | Missing% (present/N) | Cardinality | Example | Min/p05/p50/p95/Max |
| --- | --- | --- | --- | --- | --- | --- | --- |
| alert | `alert.metadata.confidence[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (1/145) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 |
| alert | `alert.metadata.created_at[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (1/145) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 |
| alert | `alert.metadata.mitre[]` | str=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 74.48% (37/145) | 1 | `<redacted>` | 19 / 19 / 19 / 19 / 19 |
| alert | `alert.metadata.mitre_technique[]` | str=32 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 77.93% (32/145) | 2 | `<redacted>` | 9 / 9 / 9 / 9 / 9 |
| alert | `alert.metadata.signature_severity[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (1/145) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 |
| alert | `alert.metadata.tag[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (1/145) | 1 | `<redacted>` | 41 / 41 / 41 / 41 / 41 |
| alert | `alert.metadata.updated_at[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.31% (1/145) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 |
| dns | `dns.queries[]` | dict=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (6/6) | 2 | `{...}` | — |
| dns | `dns.queries[].rrname` | str=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (6/6) | 2 | `<redacted>` | 12 / 12 / 12 / 28 / 28 |
| dns | `dns.queries[].rrtype` | str=6 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (6/6) | 2 | `<redacted>` | 3 / 3 / 3 / 3 / 3 |
| flow | `flow.exception_policy[]` | dict=21 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.98% (21/125628) | 2 | `{...}` | — |
| flow | `flow.exception_policy[].policy` | str=21 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.98% (21/125628) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 |
| flow | `flow.exception_policy[].target` | str=21 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.98% (21/125628) | 2 | `<redacted>` | 15 / 15 / 15 / 16 / 16 |
| mdns | `mdns.authorities[]` | dict=7 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 69.57% (7/23) | 1 | `{...}` | — |
| mdns | `mdns.authorities[].0` | empty=7, str=7 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 69.57% (7/23) | 1 | `<redacted>` | 0 / 0 / 0 / 0 / 0 |
| mdns | `mdns.authorities[].rrname` | empty=7, str=7 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 69.57% (7/23) | 1 | `<redacted>` | 0 / 0 / 0 / 0 / 0 |
| mdns | `mdns.flags[]` | str=35 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 69.57% (7/23) | 5 | `<redacted>` | 1 / 1 / 2 / 2 / 2 |
| mdns | `mdns.queries[]` | dict=25 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (23/23) | 4 | `{...}` | — |
| mdns | `mdns.queries[].rrname` | empty=7, str=25 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (23/23) | 4 | `<redacted>` | 0 / 0 / 28 / 28 / 28 |
| mdns | `mdns.queries[].rrtype` | str=25 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (23/23) | 2 | `<redacted>` | 1 / 1 / 3 / 3 / 3 |
| snmp | `snmp.vars[]` | str=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 50.00% (5/10) | 1 | `<redacted>` | 17 / 17 / 17 / 17 / 17 |
| stats | `stats.detect.engines[]` | dict=663 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (663/663) | 1 | `{...}` | — |
| stats | `stats.detect.engines[].id` | int=663 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (663/663) | 1 | `0` | 0 / 0 / 0 / 0 / 0 |
| stats | `stats.detect.engines[].last_reload` | str=663 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (663/663) | 1 | `<redacted>` | 31 / 31 / 31 / 31 / 31 |
| stats | `stats.detect.engines[].rules_failed` | int=663 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (663/663) | 1 | `0` | 0 / 0 / 0 / 0 / 0 |
| stats | `stats.detect.engines[].rules_loaded` | int=663 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (663/663) | 1 | `52167` | 52167 / 52167 / 52167 / 52167 / 52167 |
| stats | `stats.detect.engines[].rules_skipped` | int=663 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (663/663) | 1 | `0` | 0 / 0 / 0 / 0 / 0 |
| wazuh/sshd | `rule.gdpr[]` | str=1330 | Metadata rule Wazuh | 15.10% (669/788) | 2 | `<redacted>` | 7 / 7 / 7 / 9 / 9 |
| wazuh/sshd | `rule.gpg13[]` | str=749 | Metadata rule Wazuh | 7.87% (726/788) | 3 | `<redacted>` | 3 / 3 / 3 / 3 / 3 |
| wazuh/sshd | `rule.groups[]` | str=2486 | Metadata rule Wazuh | 0.00% (788/788) | 12 | `<redacted>` | 3 / 3 / 6 / 21 / 23 |
| wazuh/sshd | `rule.hipaa[]` | str=669 | Metadata rule Wazuh | 15.10% (669/788) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 |
| wazuh/sshd | `rule.mitre.id[]` | str=1141 | Metadata rule Wazuh | 8.12% (724/788) | 4 | `<redacted>` | 5 / 5 / 9 / 9 / 9 |
| wazuh/sshd | `rule.mitre.tactic[]` | str=1165 | Metadata rule Wazuh | 8.12% (724/788) | 6 | `<redacted>` | 11 / 16 / 17 / 17 / 20 |
| wazuh/sshd | `rule.mitre.technique[]` | str=1141 | Metadata rule Wazuh | 8.12% (724/788) | 4 | `<redacted>` | 3 / 3 / 11 / 17 / 17 |
| wazuh/sshd | `rule.nist_800_53[]` | str=1350 | Metadata rule Wazuh | 15.10% (669/788) | 4 | `<redacted>` | 4 / 4 / 4 / 5 / 5 |
| wazuh/sshd | `rule.pci_dss[]` | str=1342 | Metadata rule Wazuh | 15.10% (669/788) | 4 | `<redacted>` | 4 / 6 / 6 / 6 / 6 |
| wazuh/sshd | `rule.tsc[]` | str=2668 | Metadata rule Wazuh | 15.10% (669/788) | 4 | `<redacted>` | 5 / 5 / 5 / 5 / 5 |
| wazuh/suricata | `data.alert.metadata.confidence[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (1/146) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 |
| wazuh/suricata | `data.alert.metadata.created_at[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (1/146) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 |
| wazuh/suricata | `data.alert.metadata.mitre[]` | str=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 74.66% (37/146) | 1 | `<redacted>` | 19 / 19 / 19 / 19 / 19 |
| wazuh/suricata | `data.alert.metadata.mitre_technique[]` | str=32 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 78.08% (32/146) | 2 | `<redacted>` | 9 / 9 / 9 / 9 / 9 |
| wazuh/suricata | `data.alert.metadata.signature_severity[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (1/146) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 |
| wazuh/suricata | `data.alert.metadata.tag[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (1/146) | 1 | `<redacted>` | 41 / 41 / 41 / 41 / 41 |
| wazuh/suricata | `data.alert.metadata.updated_at[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.32% (1/146) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 |
| wazuh/suricata | `rule.groups[]` | str=723 | Metadata rule Wazuh | 0.00% (146/146) | 15 | `<redacted>` | 2 / 2 / 7 / 19 / 23 |
| wazuh/suricata | `rule.mitre.id[]` | str=143 | Metadata rule Wazuh | 2.05% (143/146) | 5 | `<redacted>` | 5 / 5 / 5 / 9 / 9 |
| wazuh/suricata | `rule.mitre.tactic[]` | str=143 | Metadata rule Wazuh | 2.05% (143/146) | 3 | `<redacted>` | 9 / 9 / 9 / 19 / 19 |
| wazuh/suricata | `rule.mitre.technique[]` | str=143 | Metadata rule Wazuh | 2.05% (143/146) | 5 | `<redacted>` | 11 / 13 / 25 / 27 / 27 |

</details>

<details>
<summary>snapshot_explicit — 92 path phần tử</summary>

| Subtype | Field | Dtype=count | Meaning/unit | Missing% (present/N) | Cardinality | Example | Min/p05/p50/p95/Max |
| --- | --- | --- | --- | --- | --- | --- | --- |
| alert | `alert.metadata.confidence[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.84% (1/607) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 |
| alert | `alert.metadata.created_at[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.84% (1/607) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 |
| alert | `alert.metadata.mitre[]` | str=71 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 88.30% (71/607) | 1 | `<redacted>` | 19 / 19 / 19 / 19 / 19 |
| alert | `alert.metadata.mitre_tactic[]` | str=18 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 97.03% (18/607) | 1 | `<redacted>` | 19 / 19 / 19 / 19 / 19 |
| alert | `alert.metadata.mitre_technique[]` | str=283 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 53.38% (283/607) | 3 | `<redacted>` | 9 / 9 / 9 / 9 / 9 |
| alert | `alert.metadata.signature_severity[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.84% (1/607) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 |
| alert | `alert.metadata.tag[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.84% (1/607) | 1 | `<redacted>` | 41 / 41 / 41 / 41 / 41 |
| alert | `alert.metadata.updated_at[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.84% (1/607) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 |
| dns | `dns.answers[]` | dict=163 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 35 | `{...}` | — |
| dns | `dns.answers[].rdata` | str=163 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 35 | `<redacted>` | 12 / 12 / 39 / 39 / 39 |
| dns | `dns.answers[].rrname` | str=163 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 6 | `<redacted>` | 14 / 15 / 29 / 29 / 29 |
| dns | `dns.answers[].rrtype` | str=163 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 3 | `<redacted>` | 1 / 1 / 4 / 4 / 5 |
| dns | `dns.answers[].ttl` | int=163 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 1 | `5` | 5 / 5 / 5 / 5 / 5 |
| dns | `dns.authorities[]` | dict=77 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 8 | `{...}` | — |
| dns | `dns.authorities[].rdata` | str=72 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 68.00% (24/75) | 3 | `<redacted>` | 17 / 17 / 17 / 17 / 17 |
| dns | `dns.authorities[].rrname` | str=77 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 3 | `<redacted>` | 10 / 10 / 10 / 12 / 20 |
| dns | `dns.authorities[].rrtype` | str=77 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 2 | `<redacted>` | 2 / 2 / 2 / 3 / 3 |
| dns | `dns.authorities[].soa` | dict=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 93.33% (5/75) | 2 | `{...}` | — |
| dns | `dns.authorities[].soa.expire` | int=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 93.33% (5/75) | 1 | `604800` | 604800 / 604800 / 604800 / 604800 / 604800 |
| dns | `dns.authorities[].soa.minimum` | int=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 93.33% (5/75) | 2 | `3600` | 3600 / 3600 / 10800 / 10800 / 10800 |
| dns | `dns.authorities[].soa.mname` | str=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 93.33% (5/75) | 2 | `<redacted>` | 9 / 9 / 9 / 17 / 17 |
| dns | `dns.authorities[].soa.refresh` | int=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 93.33% (5/75) | 2 | `3600` | 3600 / 3600 / 3600 / 10800 / 10800 |
| dns | `dns.authorities[].soa.retry` | int=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 93.33% (5/75) | 2 | `1200` | 1200 / 1200 / 1200 / 3600 / 3600 |
| dns | `dns.authorities[].soa.rname` | str=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 93.33% (5/75) | 2 | `<redacted>` | 14 / 14 / 14 / 24 / 24 |
| dns | `dns.authorities[].soa.serial` | int=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 93.33% (5/75) | 2 | `1` | 1 / 1 / 1 / 2018065864 / 2018065864 |
| dns | `dns.authorities[].ttl` | int=77 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 61.33% (29/75) | 1 | `5` | 5 / 5 / 5 / 5 / 5 |
| dns | `dns.grouped.AAAA[]` | str=98 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 76.00% (18/75) | 14 | `<redacted>` | 39 / 39 / 39 / 39 / 39 |
| dns | `dns.grouped.A[]` | str=61 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 85.33% (11/75) | 19 | `<redacted>` | 12 / 12 / 14 / 15 / 15 |
| dns | `dns.grouped.CNAME[]` | str=4 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 97.33% (2/75) | 2 | `<redacted>` | 15 / 15 / 15 / 23 / 23 |
| dns | `dns.queries[]` | dict=75 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (75/75) | 13 | `{...}` | — |
| dns | `dns.queries[].rrname` | str=75 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (75/75) | 9 | `<redacted>` | 12 / 14 / 29 / 29 / 32 |
| dns | `dns.queries[].rrtype` | str=75 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 0.00% (75/75) | 5 | `<redacted>` | 1 / 1 / 3 / 4 / 4 |
| flow | `flow.exception_policy[]` | dict=72 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.95% (72/154380) | 2 | `{...}` | — |
| flow | `flow.exception_policy[].policy` | str=72 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.95% (72/154380) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 |
| flow | `flow.exception_policy[].target` | str=72 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.95% (72/154380) | 2 | `<redacted>` | 15 / 15 / 16 / 16 / 16 |
| mdns | `mdns.additionals[]` | dict=40 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 99.76% (40/16469) | 10 | `{...}` | — |
| mdns | `mdns.additionals[].nsec` | str=40 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 99.76% (40/16469) | 2 | `<redacted>` | 8 / 8 / 8 / 11 / 11 |
| mdns | `mdns.additionals[].rrname` | str=40 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 99.76% (40/16469) | 10 | `<redacted>` | 42 / 42 / 42 / 42 / 42 |
| mdns | `mdns.answers[]` | dict=10056 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 66.61% (5499/16469) | 21 | `{...}` | — |
| mdns | `mdns.answers[].a` | str=1671 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 89.90% (1663/16469) | 6 | `<redacted>` | 7 / 12 / 13 / 13 / 14 |
| mdns | `mdns.answers[].aaaa` | str=3679 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 77.67% (3677/16469) | 6 | `<redacted>` | 39 / 39 / 39 / 39 / 39 |
| mdns | `mdns.answers[].ptr` | str=4706 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 71.44% (4704/16469) | 1 | `<redacted>` | 28 / 28 / 28 / 28 / 28 |
| mdns | `mdns.answers[].rrname` | str=10056 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 66.61% (5499/16469) | 16 | `<redacted>` | 21 / 26 / 28 / 72 / 72 |
| mdns | `mdns.authorities[]` | dict=7225 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.06% (3613/16469) | 7 | `{...}` | — |
| mdns | `mdns.authorities[].0` | empty=7, str=7 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 99.96% (7/16469) | 1 | `<redacted>` | 0 / 0 / 0 / 0 / 0 |
| mdns | `mdns.authorities[].a` | str=1187 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 92.81% (1184/16469) | 2 | `<redacted>` | 13 / 13 / 13 / 13 / 14 |
| mdns | `mdns.authorities[].aaaa` | str=2422 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 85.29% (2422/16469) | 1 | `<redacted>` | 39 / 39 / 39 / 39 / 39 |
| mdns | `mdns.authorities[].ptr` | str=3609 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.10% (3606/16469) | 1 | `<redacted>` | 28 / 28 / 28 / 28 / 28 |
| mdns | `mdns.authorities[].rrname` | empty=7, str=7225 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 78.06% (3613/16469) | 5 | `<redacted>` | 0 / 26 / 28 / 72 / 72 |
| mdns | `mdns.flags[]` | str=5534 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 66.57% (5506/16469) | 5 | `<redacted>` | 1 / 2 / 2 / 2 / 2 |
| mdns | `mdns.queries[]` | dict=21133 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 33.39% (10970/16469) | 16 | `{...}` | — |
| mdns | `mdns.queries[].rrname` | empty=7, str=21133 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 33.39% (10970/16469) | 16 | `<redacted>` | 0 / 15 / 16 / 72 / 72 |
| mdns | `mdns.queries[].rrtype` | str=21133 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 33.39% (10970/16469) | 4 | `<redacted>` | 1 / 3 / 3 / 3 / 3 |
| snmp | `snmp.vars[]` | str=5 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 50.00% (5/10) | 1 | `<redacted>` | 17 / 17 / 17 / 17 / 17 |
| stats | `stats.detect.engines[]` | dict=16090 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (16090/16090) | 26 | `{...}` | — |
| stats | `stats.detect.engines[].id` | int=16090 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (16090/16090) | 1 | `0` | 0 / 0 / 0 / 0 / 0 |
| stats | `stats.detect.engines[].last_reload` | str=16090 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (16090/16090) | 26 | `<redacted>` | 31 / 31 / 31 / 31 / 31 |
| stats | `stats.detect.engines[].rules_failed` | int=16090 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (16090/16090) | 2 | `0` | 0 / 0 / 0 / 0 / 4 |
| stats | `stats.detect.engines[].rules_loaded` | int=16090 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (16090/16090) | 5 | `52157` | 52157 / 52157 / 52161 / 52167 / 52167 |
| stats | `stats.detect.engines[].rules_skipped` | int=16090 | Chỉ số vận hành Suricata theo nhánh; đơn vị chi tiết UNKNOWN | 0.00% (16090/16090) | 1 | `0` | 0 / 0 / 0 / 0 / 0 |
| tls | `tls.client_alpns[]` | str=2 | Thuộc tính giao thức hoặc giao dịch theo nhánh; kiểm producer khi dùng | 99.53% (1/214) | 2 | `<redacted>` | 2 / 2 / 2 / 2 / 8 |
| wazuh/other | `rule.gdpr[]` | str=173 | Metadata rule Wazuh | 0.57% (173/174) | 2 | `<redacted>` | 7 / 7 / 7 / 9 / 9 |
| wazuh/other | `rule.gpg13[]` | str=341 | Metadata rule Wazuh | 5.17% (165/174) | 6 | `<redacted>` | 3 / 3 / 3 / 4 / 4 |
| wazuh/other | `rule.groups[]` | str=400 | Metadata rule Wazuh | 0.00% (174/174) | 8 | `<redacted>` | 3 / 3 / 6 / 22 / 22 |
| wazuh/other | `rule.hipaa[]` | str=159 | Metadata rule Wazuh | 8.62% (159/174) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 |
| wazuh/other | `rule.mitre.id[]` | str=91 | Metadata rule Wazuh | 47.70% (91/174) | 3 | `<redacted>` | 5 / 5 / 9 / 9 / 9 |
| wazuh/other | `rule.mitre.tactic[]` | str=269 | Metadata rule Wazuh | 47.70% (91/174) | 4 | `<redacted>` | 11 / 11 / 15 / 20 / 20 |
| wazuh/other | `rule.mitre.technique[]` | str=91 | Metadata rule Wazuh | 47.70% (91/174) | 3 | `<redacted>` | 14 / 14 / 21 / 21 / 23 |
| wazuh/other | `rule.nist_800_53[]` | str=353 | Metadata rule Wazuh | 8.62% (159/174) | 5 | `<redacted>` | 4 / 4 / 4 / 5 / 5 |
| wazuh/other | `rule.pci_dss[]` | str=238 | Metadata rule Wazuh | 0.57% (173/174) | 5 | `<redacted>` | 6 / 6 / 6 / 6 / 6 |
| wazuh/other | `rule.tsc[]` | str=509 | Metadata rule Wazuh | 5.17% (165/174) | 4 | `<redacted>` | 5 / 5 / 5 / 5 / 5 |
| wazuh/sshd | `rule.gdpr[]` | str=1527 | Metadata rule Wazuh | 13.57% (796/921) | 2 | `<redacted>` | 7 / 7 / 7 / 9 / 9 |
| wazuh/sshd | `rule.gpg13[]` | str=933 | Metadata rule Wazuh | 7.38% (853/921) | 4 | `<redacted>` | 3 / 3 / 3 / 3 / 3 |
| wazuh/sshd | `rule.groups[]` | str=2928 | Metadata rule Wazuh | 0.00% (921/921) | 12 | `<redacted>` | 3 / 3 / 6 / 21 / 23 |
| wazuh/sshd | `rule.hipaa[]` | str=796 | Metadata rule Wazuh | 13.57% (796/921) | 1 | `<redacted>` | 9 / 9 / 9 / 9 / 9 |
| wazuh/sshd | `rule.mitre.id[]` | str=1324 | Metadata rule Wazuh | 9.01% (838/921) | 5 | `<redacted>` | 5 / 5 / 9 / 9 / 9 |
| wazuh/sshd | `rule.mitre.tactic[]` | str=1462 | Metadata rule Wazuh | 9.01% (838/921) | 6 | `<redacted>` | 11 / 11 / 17 / 17 / 20 |
| wazuh/sshd | `rule.mitre.technique[]` | str=1324 | Metadata rule Wazuh | 9.01% (838/921) | 5 | `<redacted>` | 3 / 3 / 15 / 17 / 17 |
| wazuh/sshd | `rule.nist_800_53[]` | str=1655 | Metadata rule Wazuh | 13.57% (796/921) | 4 | `<redacted>` | 4 / 4 / 4 / 5 / 5 |
| wazuh/sshd | `rule.pci_dss[]` | str=1590 | Metadata rule Wazuh | 13.57% (796/921) | 4 | `<redacted>` | 4 / 6 / 6 / 6 / 6 |
| wazuh/sshd | `rule.tsc[]` | str=3119 | Metadata rule Wazuh | 13.57% (796/921) | 4 | `<redacted>` | 5 / 5 / 5 / 5 / 5 |
| wazuh/suricata | `data.alert.metadata.confidence[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.46% (1/185) | 1 | `<redacted>` | 6 / 6 / 6 / 6 / 6 |
| wazuh/suricata | `data.alert.metadata.created_at[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.46% (1/185) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 |
| wazuh/suricata | `data.alert.metadata.mitre[]` | str=37 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 80.00% (37/185) | 1 | `<redacted>` | 19 / 19 / 19 / 19 / 19 |
| wazuh/suricata | `data.alert.metadata.mitre_technique[]` | str=32 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 82.70% (32/185) | 2 | `<redacted>` | 9 / 9 / 9 / 9 / 9 |
| wazuh/suricata | `data.alert.metadata.signature_severity[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.46% (1/185) | 1 | `<redacted>` | 5 / 5 / 5 / 5 / 5 |
| wazuh/suricata | `data.alert.metadata.tag[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.46% (1/185) | 1 | `<redacted>` | 41 / 41 / 41 / 41 / 41 |
| wazuh/suricata | `data.alert.metadata.updated_at[]` | str=1 | Thuộc tính theo path; ngữ nghĩa/đơn vị chi tiết UNKNOWN nếu chưa kiểm | 99.46% (1/185) | 1 | `<redacted>` | 10 / 10 / 10 / 10 / 10 |
| wazuh/suricata | `rule.groups[]` | str=859 | Metadata rule Wazuh | 0.00% (185/185) | 15 | `<redacted>` | 2 / 2 / 7 / 12 / 23 |
| wazuh/suricata | `rule.mitre.id[]` | str=163 | Metadata rule Wazuh | 11.89% (163/185) | 5 | `<redacted>` | 5 / 5 / 5 / 9 / 9 |
| wazuh/suricata | `rule.mitre.tactic[]` | str=163 | Metadata rule Wazuh | 11.89% (163/185) | 3 | `<redacted>` | 9 / 9 / 9 / 19 / 19 |
| wazuh/suricata | `rule.mitre.technique[]` | str=163 | Metadata rule Wazuh | 11.89% (163/185) | 5 | `<redacted>` | 11 / 13 / 25 / 27 / 27 |

</details>

## 6. Data Quality

| Scope | Records / lines | Malformed / blanks / NUL / non-object | Timestamp invalid / inversions | Offsets | UTC range |
| --- | --- | --- | --- | --- | --- |
| eve raw | 126,678 / 126,678 | 0 / 0 / 0 / 0 | 0 / 29 | +0700=126678 | 2026-11-19T02:47:47.726928+00:00 → 2026-11-19T15:28:06.959699+00:00 |
| eve snapshot đếm vật lý | 3,596,155 / 3,596,235 | 80 / 0 / 0 / 0 | 0 / 21,142 | +0700=3596155 | 2026-07-31T03:03:16.645669+00:00 → 2026-11-19T15:28:06.959699+00:00 |

**VERIFIED eve.** Raw duplicate canonical cùng run = 4/126,678; khớp với run trước = 0/126,678; histogram số run trong mỗi digest = 1=126674. Snapshot chứng minh 4,346,691,928/4,590,755,658 B tiền tố lặp (94.68%), parse trực tiếp 188,464 dòng; lá chuỗi: R405_gapis_20261119T152018Z=188460. Tổng vật lý của snapshots phản ánh số lần lưu, không phải số event độc lập. Dòng raw khớp trong snapshot được so JSON sort keys rồi hash; số ở mục 3 đếm số lần xuất hiện trong snapshot, có thể lặp.

| Scope | Records / lines | Malformed / blanks / NUL / non-object | Timestamp invalid / inversions | Offsets | UTC range |
| --- | --- | --- | --- | --- | --- |
| alerts raw | 934 / 934 | 0 / 0 / 0 / 0 | 0 / 7 | +0000=934 | 2026-11-19T02:48:12.953000+00:00 → 2026-11-19T15:23:52.509000+00:00 |
| alerts snapshot đếm vật lý | 16,713 / 16,713 | 0 / 0 / 0 / 0 | 0 / 100 | +0000=16713 | 2026-11-19T01:14:31.176000+00:00 → 2026-11-19T15:23:52.509000+00:00 |

**VERIFIED alerts.** Raw duplicate canonical cùng run = 0/934; khớp với run trước = 0/934; histogram số run trong mỗi digest = 1=934. Snapshot chứng minh 18,073,820/19,618,853 B tiền tố lặp (92.12%), parse trực tiếp 1,280 dòng; lá chuỗi: R405_gapis_20261119T152018Z=1280. Tổng vật lý của snapshots phản ánh số lần lưu, không phải số event độc lập. Dòng raw khớp trong snapshot được so JSON sort keys rồi hash; số ở mục 3 đếm số lần xuất hiện trong snapshot, có thể lặp.

**VERIFIED checksum** 80/80 mục khớp manifest. Sai checksum: 0. Checksum chứng minh byte hiện tại khớp bản kê, provenance và nhãn vẫn cần xác minh riêng.

**VERIFIED distributions** theo toàn bộ raw: alert=145, anomaly=12, dns=6, fileinfo=37, flow=125628, http=37, mdns=23, snmp=10, ssh=66, stats=663, tftp=13, tls=38, wazuh/sshd=788, wazuh/suricata=146. Theo `[start,end)` và `[end,collect_end)` hợp lệ gộp lại (R105 chỉ có thể đếm phần episode đã rõ): alert=130, anomaly=12, dns=6, fileinfo=37, flow=109544, http=37, mdns=23, snmp=10, ssh=29, stats=600, tftp=13, tls=38, wazuh/sshd=731, wazuh/suricata=134. Domain errors đã kiểm (port chuyển được sang 0..65535 và flow field int không âm): wazuh/suricata:flow.bytes_toclient:nonnegative_int=146, wazuh/suricata:flow.bytes_toserver:nonnegative_int=146, wazuh/suricata:flow.pkts_toclient:nonnegative_int=146, wazuh/suricata:flow.pkts_toserver:nonnegative_int=146. Xem mục 5 cho null/NaN/Inf và các phân vị theo path.

**VERIFIED/ESTIMATED** Số path có một giá trị non-null quan sát theo subtype: alert=31, anomaly=9, dns=13, fileinfo=24, flow=14, http=17, mdns=9, snmp=13, ssh=10, stats=483, tftp=12, tls=18, wazuh/sshd=14, wazuh/suricata=40. Số path numeric có p05=p95 trong reservoir dù cardinality >1: flow=6, mdns=1, stats=3. NaN/Inf raw profiler: —. Do array/object và từ vựng nhiều giá trị, mục 5 dùng capped cardinality và độ dài; không chạy trích token hoặc mẫu text. Near-duplicate Wazuh cùng run sau bỏ outer `id`/`timestamp`: 0. Đây là kiểm tra projection, không phải quy tắc xóa alert hợp lệ.

| Run | EVE trước | EVE episode | EVE tail | EVE sau collect | EVE post-end chưa rõ | Wazuh trước | Wazuh episode | Wazuh tail | Wazuh sau collect | Wazuh post-end chưa rõ |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R101 | 0 | 5 | 1040 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| R102 | 0 | 95681 | 12235 | 16088 | 0 | 0 | 52 | 7 | 11 | 0 |
| R103 | 0 | 20 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R104 | 0 | 683 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| R105 | 15 | 0 | 0 | 0 | 37 | 0 | 4 | 0 | 0 | 1 |
| R201 | 7 | 2 | 18 | 4 | 0 | 4 | 40 | 16 | 0 | 0 |
| R202 | 10 | 8 | 21 | 2 | 0 | 0 | 110 | 2 | 0 | 0 |
| R203 | 15 | 28 | 16 | 0 | 0 | 53 | 181 | 2 | 0 | 0 |
| R204 | 10 | 32 | 28 | 1 | 0 | 0 | 340 | 2 | 0 | 0 |
| R205 | 9 | 1 | 19 | 1 | 0 | 0 | 24 | 14 | 0 | 0 |
| R301 | 0 | 43 | 37 | 0 | 0 | 0 | 7 | 1 | 0 | 0 |
| R302 | 0 | 39 | 17 | 0 | 0 | 0 | 6 | 1 | 0 | 0 |
| R303 | 0 | 45 | 15 | 0 | 0 | 0 | 6 | 1 | 0 | 0 |
| R304 | 0 | 38 | 22 | 0 | 0 | 0 | 7 | 1 | 0 | 0 |
| R305 | 0 | 51 | 19 | 0 | 0 | 0 | 6 | 1 | 0 | 0 |
| R401 | 0 | 35 | 15 | 0 | 0 | 0 | 5 | 0 | 0 | 0 |
| R402 | 0 | 47 | 14 | 0 | 0 | 0 | 10 | 0 | 0 | 0 |
| R403 | 0 | 54 | 12 | 0 | 0 | 0 | 5 | 0 | 0 | 0 |
| R404 | 0 | 46 | 16 | 0 | 0 | 0 | 8 | 2 | 0 | 0 |
| R405 | 0 | 65 | 12 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |

**VERIFIED R102/R105.** R102 chiếm 97.89% EVE raw, 16,088 record sau collect end. Timestamp raw EVE đầu đến sau mốc start khai báo. Bảng snapshot phân loại theo mốc đã xác minh của mỗi run; `absent_raw` là canonical object chưa thấy ở raw cùng run. R105 có thể kiểm khoảng episode, không xác định được tail dự định. Snapshot lịch sử khác tên `R102_scan_20261119T025718Z` chỉ có Wazuh, không có manifest raw song hành.

| Snapshot / source | Window / subtype / membership counts |
| --- | --- |
| R102/alerts | episode/wazuh/suricata=66, episode/wazuh/suricata/absent_raw=14, tail/wazuh/suricata=7 |
| R102/eve | episode/alert=65, episode/alert/absent_raw=13, episode/flow=112391, episode/flow/absent_raw=16829, episode/mdns=2, episode/stats=82, episode/stats/absent_raw=17, tail/alert=7, tail/flow=12220, tail/stats=8 |
| R105/alerts | episode/wazuh/suricata=4 |
| R105/eve | 0 record trong episode; tail chưa rõ |

R102 có **16.859 EVE và 14 Wazuh trong cửa sổ hợp lệ ở snapshot nhưng vắng trong raw**. Nếu cần tái tạo capture, dùng snapshot cùng run đã xác minh tiền tố, lọc nửa mở theo timestamp và lưu manifest dẫn xuất riêng. Đo lại phân bố và overlap vì split ở mục 11 dùng dữ liệu raw. Bốn counter Wazuh được tính ở bảng lỗi miền vì kiểu JSON của chúng là chuỗi. Parser có thể chuyển kiểu để kiểm tra alert, còn counter tại thời điểm alert vẫn không đủ điều kiện làm feature flow hoàn tất.

**VERIFIED thời gian/đa nguồn.** 117/130 Wazuh Suricata trong split có `full_log` trùng EVE alert cùng run theo JSON canonical. Đối chiếu full_log trên raw tất cả run: dest_port_both=141, dest_port_equal_string=141, flow_id_both=143, flow_id_equal_string=0, parseable_eve_alert=143, proto_both=143, proto_equal_string=143, src_port_both=141, src_port_equal_string=141, under_60s=143. Trong split, 109,544/109,544 flow emit chậm ≥1 s; 108,941 chậm ≥60 s; 31 bắt đầu trước episode; 299 kết thúc tại/sau episode. Flow sai thứ tự start/end: 0; emit trước end: 0; thiếu timestamp thành phần: 0.

## 7. Label Audit

| Raw label | Count | % trên 20 episode | Independent groups | Label source | Reliability |
| --- | --- | --- | --- | --- | --- |
| `network_service_scanning` | 5 | 25.00% | 5 run vật lý; 1 ngày chung; số capture độc lập UNKNOWN | `ground_truth.csv.scenario` + `run.json.scenario` | Warrant cho kịch bản episode; event UNKNOWN |
| `brute_force_ssh` | 5 | 25.00% | 5 run vật lý; 1 ngày chung; số capture độc lập UNKNOWN | `ground_truth.csv.scenario` + `run.json.scenario` | Warrant cho kịch bản episode; event UNKNOWN |
| `http_get_beaconing` | 5 | 25.00% | 5 run vật lý; 1 ngày chung; số capture độc lập UNKNOWN | `ground_truth.csv.scenario` + `run.json.scenario` | Warrant cho kịch bản episode; event UNKNOWN |
| `c2_googleapis_beacon` | 5 | 25.00% | 5 run vật lý; 1 ngày chung; số capture độc lập UNKNOWN | `ground_truth.csv.scenario` + `run.json.scenario` | Warrant cho kịch bản episode; event UNKNOWN |
| `kind=attack` | 20 | 100.00% | 20 run vật lý | `ground_truth.csv.kind` | Episode only |
| `benign` | 0 | 0.00% | 0 | Không có annotation benign | Chưa xác minh benign |
| `success=yes` | 16 | 80.00% | 16 run vật lý | `ground_truth.csv.success` | Kết quả tự khai cấp episode |
| `success=no` | 4 | 20.00% | 4 run vật lý | `ground_truth.csv.success` | Kết quả tự khai cấp episode |

**VERIFIED** 0 giá trị bất đồng giữa CSV và manifest ở `run_id`, `scenario`, `start_utc`, `end_utc`; 20/20 host annotation khớp target. Manifest `run_id` khác tên thư mục ở: 0. Không ghép snapshot bằng tiền tố mã run ngắn. Cardinality ẩn danh của metadata theo lớp: all/agent_id=1, all/attacker=1, all/c2_endpoint=2, all/c2_server=2, all/target=1, all/tool=20, brute_force_ssh/agent_id=1, brute_force_ssh/attacker=1, brute_force_ssh/target=1, brute_force_ssh/tool=5, c2_googleapis_beacon/agent_id=1, c2_googleapis_beacon/attacker=1, c2_googleapis_beacon/c2_endpoint=1, c2_googleapis_beacon/c2_server=1, c2_googleapis_beacon/target=1, c2_googleapis_beacon/tool=5, http_get_beaconing/agent_id=1, http_get_beaconing/attacker=1, http_get_beaconing/c2_endpoint=1, http_get_beaconing/c2_server=1, http_get_beaconing/target=1, http_get_beaconing/tool=5, network_service_scanning/agent_id=1, network_service_scanning/attacker=1, network_service_scanning/target=1, network_service_scanning/tool=5.

Bảng theo tệp raw alert. SID khớp là heuristic hành vi rule, không phải nhãn độc lập. Dùng `EXPECTED_RULE` trong script, danh sách dựa trên local_rules; đếm match trong episode/tail rõ mốc.

| Run | Scenario | Episode kind/success | Alerts tổng | Rule match episode+tail | Raw `rule.id` counts |
| --- | --- | --- | --- | --- | --- |
| R101 | network_service_scanning | attack/yes=1 | 1 | 1 | 100102=1 |
| R102 | network_service_scanning | attack/yes=1 | 70 | 59 | 100102=70 |
| R103 | network_service_scanning | attack/no=1 | 0 | 0 | — |
| R104 | network_service_scanning | attack/yes=1 | 1 | 0 | 86601=1 |
| R105 | network_service_scanning | attack/yes=1 | 5 | 2 | 100101=2, 100103=1, 86601=2 |
| R201 | brute_force_ssh | attack/no=1 | 60 | 5 | 100110=5, 2502=8, 5503=9, 5551=1, 5710=2, 5760=35 |
| R202 | brute_force_ssh | attack/no=1 | 112 | 9 | 100110=9, 2501=8, 2502=12, 40111=2, 5503=14, 5551=1, 5758=8, 5760=58 |
| R203 | brute_force_ssh | attack/yes=1 | 236 | 15 | 100110=17, 100111=2, 2501=20, 2502=21, 40111=5, 5501=2, 5502=2, 5503=24, 5551=3, 5758=19, 5760=121 |
| R204 | brute_force_ssh | attack/no=1 | 342 | 25 | 100110=25, 2501=32, 2502=31, 40111=8, 5503=33, 5551=4, 5758=30, 5760=179 |
| R205 | brute_force_ssh | attack/yes=1 | 38 | 4 | 100110=2, 100111=2, 2502=4, 5501=2, 5502=2, 5503=7, 5551=1, 5760=18 |
| R301 | http_get_beaconing | attack/yes=1 | 8 | 8 | 100001=8 |
| R302 | http_get_beaconing | attack/yes=1 | 7 | 7 | 100001=7 |
| R303 | http_get_beaconing | attack/yes=1 | 7 | 7 | 100001=7 |
| R304 | http_get_beaconing | attack/yes=1 | 8 | 8 | 100001=8 |
| R305 | http_get_beaconing | attack/yes=1 | 7 | 7 | 100001=7 |
| R401 | c2_googleapis_beacon | attack/yes=1 | 5 | 5 | 100206=5 |
| R402 | c2_googleapis_beacon | attack/yes=1 | 10 | 10 | 100206=10 |
| R403 | c2_googleapis_beacon | attack/yes=1 | 5 | 5 | 100206=5 |
| R404 | c2_googleapis_beacon | attack/yes=1 | 10 | 10 | 100206=10 |
| R405 | c2_googleapis_beacon | attack/yes=1 | 2 | 2 | 100206=2 |

**VERIFIED** đối soát vai trò endpoint trong dry run, gộp episode và tail. `attacker_target` và `target_attacker` là hai hướng theo manifest; `ssh_src_agent` so nguồn SSH với endpoint và agent manifest. Trùng endpoint/timing chỉ hỗ trợ đối soát, không chứng minh event label.

| Scenario | Subtype | N | Endpoint-role counts |
| --- | --- | --- | --- |
| brute_force_ssh | flow | 57 | attacker_target=57 |
| brute_force_ssh | wazuh/sshd | 731 | other_or_unavailable=64, ssh_src_agent=667 |
| c2_googleapis_beacon | alert | 32 | target_attacker=32 |
| c2_googleapis_beacon | flow | 41 | other_or_unavailable=2, target_attacker=39 |
| c2_googleapis_beacon | tls | 38 | target_attacker=38 |
| c2_googleapis_beacon | wazuh/suricata | 32 | target_attacker=32 |
| http_get_beaconing | alert | 37 | target_attacker=37 |
| http_get_beaconing | flow | 38 | other_or_unavailable=1, target_attacker=37 |
| http_get_beaconing | http | 37 | target_attacker=37 |
| http_get_beaconing | wazuh/suricata | 37 | target_attacker=37 |
| network_service_scanning | alert | 61 | attacker_target=61 |
| network_service_scanning | flow | 109408 | attacker_target=109403, other_or_unavailable=3, target_other=2 |
| network_service_scanning | wazuh/suricata | 61 | attacker_target=61 |

Nhãn `kind=attack` thuộc **episode**. Trạng thái `success=no`, không có alert, rule level thấp, flow không gắn alert và phần lịch sử ngoài cửa sổ đều cần giữ là `unknown` khi gán nhãn event. Không lan nhãn episode sang toàn bộ dòng. Có thể gộp bốn `scenario` thành `attack` ở cấp episode. Gộp hai kịch bản beacon thành một họ chỉ nên thử nếu người gán nhãn chấp thuận taxonomy và hợp đồng telemetry có đủ đại diện cho cả HTTP và TLS. `rule.id`/MITRE làm weak labels chỉ cho bài toán tái hiện rule, không xác lập ground truth độc lập. Dòng khớp SID kỳ vọng và thiên về cặp endpoint đúng vai trò là ứng viên để adjudicate. Các dòng khác chưa xác định, không phải negative. Tách `unknown`, `negative` đã adjudicate, `positive` đã adjudicate trong bảng nhãn dẫn xuất. Giữ annotation provenance, người đánh giá, cửa sổ và lý do.

## 8. Leakage Audit

| Trường hoặc đơn vị | Rủi ro và bằng chứng | Xử lý |
|---|---|---|
| `ground_truth.*`, `run.*`, `success`, tên tệp, `episode_id`, `run_id` | Tiết lộ lớp và kết quả của kịch bản. Nhãn tồn tại ở metadata | Metadata-only, split và đối soát |
| `alert.signature[_id]`, `alert.category`, `rule.id`, `rule.description`, `rule.groups`, `rule.mitre.*`, `rule.level` | `wazuh/rules/local_rules.xml:7–35,69–109,193–209` gắn rule theo signature và ngữ cảnh. Tương quan SSH có rule phụ thuộc lịch sử tại dòng 45–64 | Drop cho behavior detection; metadata để báo cáo. Conditional cho triage nếu target do analyst gán độc lập. Rule/level dùng làm baseline và ghi ablation có/không rule |
| `rule.firedtimes`, `rule.frequency`, `previous_output`, `previous_log` | Phụ thuộc rule state, restart và điều kiện tương quan. Có thể mã hóa kịch bản hoặc chứa text nhạy cảm | `firedtimes` conditional riêng cho triage, clip/log1p và kiểm tra drift. Loại text và trường hậu nghiệm |
| IP, port, user, agent/manager, `flow_id`, ID record, `community_id`, hostname/SNI, URI, JA* nếu có | Fingerprint host, công cụ, lab hoặc session. Manifest chỉ có một tập môi trường nhỏ. Port đích/service category và `app_proto` có thể làm proxy lớp | Chỉ dùng identity cho join, dedup, nhóm và điều tra. Cho phép protocol/service bucket nếu đã ablate và thử môi trường mới. Loại hằng số endpoint và port cụ thể khỏi pilot mặc định |
| `full_log`, `message`, câu mô tả, tên file, header, TLS certificate | Có thể chứa signature, secret, tool marker và label. `full_log` của Wazuh chứa EVE JSON cùng sự kiện | Không đưa raw text vào model. Parse typed allowlist khi có nhu cầu đối soát, tránh ghi lại phần nhạy cảm |
| Timestamp tuyệt đối, ngày, phase, ranh giới `collect_end_utc` | Các lớp được chạy theo từng block giờ trong một ngày | Metadata-only. Causal count/độ trễ từ thời gian tương đối chỉ trong cùng nguồn và window |
| Snapshots, bản sao nguồn chéo, key giống nhau | Prefix tích lũy và `full_log` trùng EVE. Mục 11 đo overlap theo split | Một nguồn chuẩn cho mỗi unit. Giữ các biểu diễn của cùng sự kiện trong cùng group; lọc bản clone do export bằng canonical digest/id trong phạm vi nguồn |
| `flow.*` tổng kết, `fileinfo` cuối giao dịch, cửa sổ centered/overlap | Feature chỉ có sau khi event được emit. Kết hợp theo `flow.end` có thể nhìn tương lai | Score flow sau emit. Chỉ dùng lookback causal, append-only theo event đến và trường đã sẵn có. Reset/embargo state ở split boundary |
| Imputer, encoder, scaler, class weighting, thống kê nền | Rò rỉ phân phối validation/test nếu fit toàn corpus | Fit và chọn feature từ train. Validation chọn model/ngưỡng. Test khóa đến lần đánh giá cuối |

## 9. Actual SIEM Log Schema & Redacted Samples

**VERIFIED** trên log phát sinh từ hệ thống lab. `wazuh/ossec.conf.snippet:2–5` cho agent đọc `/var/log/suricata/eve.json` dạng JSON, `docs/architecture.md:3–13` mô tả manager → indexer → Dashboard. `docs/screenshots/day6/threat-hunting-tiered-alerts.png` hiển thị `timestamp`, `agent.id`, `rule.id`, `rule.level`, `rule.mitre.id`, còn `soc-dashboard.png` cho thấy các bucket `data.src_ip` và `rule.mitre.id`. Tên index vật lý/data view hiện đang chạy **UNKNOWN**. `wazuh-alerts-*` là giả thuyết cần kiểm chứng bằng `_index`/export đã che định danh. Workspace không chứng minh `wazuh-archives-*` đang bật hoặc flow đã vào index. Route cho flow phải lấy EVE trực tiếp hoặc một mirror đã xác minh tương đương. Chưa truy cập SIEM live.

Ví dụ dưới đây là record thật trong cửa sổ run, kèm mẫu `wazuh/other` từ snapshot lịch sử được đánh dấu riêng. Các cột hiển thị thuộc allowlist, port/ID/endpoint/user đã được che. Giá trị `0` ở port/flow ID là ký hiệu che. `rule-selected` nghĩa SID trùng họ trong manifest, còn `unadjudicated` chưa có nhãn event. Không có mẫu benign đã xác minh.

**alert** — R101 (unadjudicated), R102 (unadjudicated).

```jsonl
{"alert":{"action":"allowed","severity":3,"signature_id":1000002},"dest_ip":"198.51.100.20","dest_port":0,"event_type":"alert","flow":{"bytes_toclient":0,"bytes_toserver":60,"pkts_toclient":0,"pkts_toserver":1},"flow_id":0,"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T09:48:01.404228+0700"}
{"alert":{"action":"allowed","severity":3,"signature_id":1000002},"dest_ip":"198.51.100.20","dest_port":0,"event_type":"alert","flow":{"bytes_toclient":0,"bytes_toserver":74,"pkts_toclient":0,"pkts_toserver":1},"flow_id":0,"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T10:01:44.405821+0700"}
```

**anomaly** — R104 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"anomaly","flow_id":0,"proto":"UDP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T10:27:07.220898+0700"}
```

**dns** — R104 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"dns":{"rcode":"NOERROR","type":"request"},"event_type":"dns","flow_id":0,"proto":"UDP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T10:27:06.456837+0700"}
```

**fileinfo** — R301 (unadjudicated), R302 (unadjudicated).

```jsonl
{"app_proto":"http","dest_ip":"198.51.100.20","dest_port":0,"event_type":"fileinfo","flow_id":0,"http":{"http_method":"GET","length":6,"status":200},"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T14:29:39.700245+0700"}
{"app_proto":"http","dest_ip":"198.51.100.20","dest_port":0,"event_type":"fileinfo","flow_id":0,"http":{"http_method":"GET","length":6,"status":200},"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T14:39:25.491372+0700"}
```

**flow** — R101 (unadjudicated), R102 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"flow","flow":{"age":0,"bytes_toclient":54,"bytes_toserver":60,"pkts_toclient":1,"pkts_toserver":1,"state":"closed"},"flow_id":0,"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T09:49:01.642348+0700"}
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"flow","flow":{"age":0,"bytes_toclient":54,"bytes_toserver":74,"pkts_toclient":1,"pkts_toserver":1,"state":"closed"},"flow_id":0,"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T10:01:44.256218+0700"}
```

**http** — R301 (unadjudicated), R302 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"http","flow_id":0,"http":{"http_method":"GET","length":6,"status":200},"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T14:29:39.699344+0700"}
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"http","flow_id":0,"http":{"http_method":"GET","length":6,"status":200},"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T14:39:25.490748+0700"}
```

**mdns** — R102 (unadjudicated), R104 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"mdns","flow_id":0,"proto":"UDP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T10:08:08.034493+0700"}
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"mdns","flow_id":0,"proto":"UDP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T10:27:34.127549+0700"}
```

**snmp** — R104 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"snmp","flow_id":0,"proto":"UDP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T10:27:07.220897+0700"}
```

**ssh** — R101 (unadjudicated), R202 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"ssh","flow_id":0,"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"ssh":{},"timestamp":"2026-11-19T09:49:10.657218+0700"}
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"ssh","flow_id":0,"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"ssh":{},"timestamp":"2026-11-19T12:16:32.222337+0700"}
```

**stats** — R101 (unadjudicated), R102 (unadjudicated).

```jsonl
{"event_type":"stats","timestamp":"2026-11-19T09:47:47.726928+0700"}
{"event_type":"stats","timestamp":"2026-11-19T10:01:47.836164+0700"}
```

**tftp** — R104 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"tftp","flow_id":0,"proto":"UDP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T10:26:42.802361+0700"}
```

**tls** — R401 (unadjudicated), R402 (unadjudicated).

```jsonl
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"tls","flow_id":0,"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T21:51:32.831306+0700","tls":{"version":"TLS 1.3"}}
{"dest_ip":"198.51.100.20","dest_port":0,"event_type":"tls","flow_id":0,"proto":"TCP","src_ip":"192.0.2.10","src_port":0,"timestamp":"2026-11-19T21:57:29.840079+0700","tls":{"version":"TLS 1.3"}}
```

**wazuh/other** — R102 snapshot lịch sử (unadjudicated), R102 snapshot lịch sử (unadjudicated).

```jsonl
{"decoder":{"name":"ossec"},"rule":{"firedtimes":1,"id":"502","level":3},"timestamp":"2026-11-19T01:14:31.176+0000"}
{"data":{},"decoder":{"name":"ossec"},"rule":{"firedtimes":1,"id":"503","level":3},"timestamp":"2026-11-19T01:59:13.764+0000"}
```

**wazuh/sshd** — R201 (unadjudicated), R202 (unadjudicated).

```jsonl
{"data":{"dstuser":"<redacted>","srcip":"<redacted>"},"decoder":{"name":"pam"},"rule":{"firedtimes":16,"id":"5503","level":5},"timestamp":"2026-11-19T04:56:53.520+0000"}
{"data":{"dstuser":"<redacted>","srcip":"<redacted>"},"decoder":{"name":"pam"},"rule":{"firedtimes":1,"id":"5503","level":5},"timestamp":"2026-11-19T05:16:26.760+0000"}
```

**wazuh/suricata** — R101 (rule-selected), R102 (rule-selected).

```jsonl
{"data":{"alert":{"action":"allowed","severity":"3","signature_id":"1000002"},"dest_ip":"198.51.100.20","dest_port":"<redacted>","event_type":"alert","flow":{"bytes_toclient":"0","bytes_toserver":"60","pkts_toclient":"0","pkts_toserver":"1"},"flow_id":"<redacted>","proto":"TCP","src_ip":"192.0.2.10","src_port":"<redacted>","timestamp":"2026-11-19T09:48:01.404228+0700"},"decoder":{"name":"json"},"rule":{"firedtimes":1,"id":"100102","level":10},"timestamp":"2026-11-19T02:48:12.953+0000"}
{"data":{"alert":{"action":"allowed","severity":"3","signature_id":"1000002"},"dest_ip":"198.51.100.20","dest_port":"<redacted>","event_type":"alert","flow":{"bytes_toclient":"0","bytes_toserver":"74","pkts_toclient":"0","pkts_toserver":"1"},"flow_id":"<redacted>","proto":"TCP","src_ip":"192.0.2.10","src_port":"<redacted>","timestamp":"2026-11-19T10:01:34.395825+0700"},"decoder":{"name":"json"},"rule":{"firedtimes":11,"id":"100102","level":10},"timestamp":"2026-11-19T03:01:46.225+0000"}
```

## 10. Feature Compatibility Matrix

Hiện chưa có cột feature huấn luyện được phê duyệt. Bảng liệt kê từng trường ứng viên, các trường hỗ trợ và nhóm bị loại. `EXACT` nghĩa cùng ngữ nghĩa tại nguồn đã quan sát. Chứng cứ archived **VERIFIED**, xác nhận live mới **UNVERIFIED** cho tất cả route dưới đây. `MISSING` áp dụng tại nguồn/loại log đánh giá cụ thể.

| Training field | Live field path dự kiến | Biến đổi / đơn vị / hướng | Có khi nào | Status và chứng cứ |
|---|---|---|---|---|
| `proto` | EVE `proto` | Enum protocol, giữ vocab train + `OTHER` | EVE event đến | EXACT EVE flow. `data.proto` của Wazuh chỉ dùng cho alert Suricata |
| `flow.pkts_toserver` | EVE `flow.pkts_toserver` | Số packet hướng client→server theo flow Suricata | Record `flow` đến | EXACT EVE, alert Wazuh MISSING cho contract flow hoàn tất |
| `flow.pkts_toclient` | EVE `flow.pkts_toclient` | Số packet hướng server→client | Như trên | EXACT EVE, như trên |
| `flow.bytes_toserver` | EVE `flow.bytes_toserver` | Byte theo sensor, hướng client→server | Như trên | EXACT EVE, như trên |
| `flow.bytes_toclient` | EVE `flow.bytes_toclient` | Byte theo sensor, hướng server→client | Như trên | EXACT EVE, như trên |
| `flow.age` | EVE `flow.age` | Giây nguyên, giữ zero nếu field hiện diện; ngữ nghĩa cần kiểm chứng lại cùng version | Như trên | EXACT EVE archive; EVE alert thiếu age của flow hoàn tất |
| `app_proto` | EVE `app_proto`; Wazuh `data.app_proto` | Enum giao thức lớp ứng dụng, `unknown`/missing riêng, tùy task | Record đến | EXACT trên EVE cùng schema; optional thiếu theo coverage |
| `flow_total_pkts`, `flow_total_bytes`, `flow_up_ratio` | Bốn counter EVE nêu trên | `p_up+p_down`, `b_up+b_down`, `b_up/(b_up+b_down)` chỉ khi mẫu số >0. O(1) mỗi flow | Khi đủ các counter hợp lệ của một `flow` | DERIVABLE. Không lấy tổng từ alert giữa flow |
| `flows_30s`, `dst_port_diversity_30s` | EVE `timestamp`, `src_ip`, `dest_port`, `event_type=flow` | Đếm flow emit và số port phân biệt theo sensor + `src_ip`, cửa sổ tumbling UTC 30 s, port vắng đứng ngoài mẫu số. Giới hạn 10.000 key hoạt động, state TTL 60 s, port set cap 256/key nếu thử. Báo overflow | Cuối cửa sổ theo thời điểm event đã đến. Không hồi tố feature về `flow.end` | DERIVABLE; 99 cửa sổ source/30 s có flow hợp lệ trong 19 run được thử, chưa có label window |
| `src_port`, `dest_port`, `src_ip`, `dest_ip`, `timestamp` | EVE cùng tên; Wazuh Suricata `data.*`; Wazuh SSH `data.srcip`, `data.srcport` nếu có | EVE port int, Wazuh thường string, parse base 10 kiểm 0..65535. SSH nguồn chỉ là endpoint client, host đích là agent. Timestamp Wazuh là envelope, timestamp EVE là timestamp event; chuẩn UTC | Record đến; identity chỉ dùng metadata | DERIVABLE cho kiểu. Wazuh SSH và Suricata INCOMPATIBLE nếu ép chung theo khóa `src_port`/`dest_port` |
| `flow_id` | EVE `flow_id`; Wazuh `data.flow_id` hoặc EVE parse từ `full_log` | Join theo nguồn/sensor và ID chính xác. `data.flow_id` và EVE trong `full_log` có 0/143 giá trị bằng nhau sau chuyển sang chuỗi, nguyên nhân cần xác minh | Record đến, metadata-only | INCOMPATIBLE để join trực tiếp bằng `data.flow_id`; dùng inner EVE chính xác khi parse được và đã đối soát |
| `http.http_method`, `http.status`, `http.length` | EVE `event_type=http`, `http.*`; nếu có trong `data.http.*` thì thuộc bản alert copy | Method enum, HTTP status code, length byte theo log ứng dụng, không quy đổi sang byte flow | EVE HTTP transaction record đến | EXACT theo schema HTTP archive. INCOMPATIBLE nếu dùng thay counters flow. URI/host không vào pilot |
| `tls.version` | EVE `event_type=tls`, `tls.version` | Chuỗi version; SNI/chứng thư chỉ metadata khi được phép | TLS event đến | EXACT riêng TLS khi có, không ghép đồng nghĩa với HTTP hoặc xác thực SSH |
| `rule.level`, `rule.firedtimes`, `decoder.name` | Wazuh `rule.level`, `rule.firedtimes`, `decoder.name` | Level int ordinal 0..16, `log1p(nonnegative firedtimes)` nếu qua ablation, decoder map họ hữu hạn `suricata`/`sshd`/`other` | Alert phát đến | EXACT trong route Wazuh đã đo. Triage-only, rule level là baseline |
| `recent_alerts_60s`, `recent_source_alerts_60s` | Wazuh `timestamp`, `agent.id` và `source_family`; source dùng `data.src_ip`/`data.srcip` nếu hợp lệ | Số alert trước đó trong `[t−60s,t)` theo agent/họ và tùy endpoint. Ring theo giây hoặc hàng đợi với TTL. Tách nguồn, cap key, kiểm out-of-order. Không encode endpoint | Sau khi nhận những alert trước, thiếu context lúc restart ghi `cold_start` | DERIVABLE, chưa đo coverage state trên live. Không đại diện số lần kết nối hoặc xác thực thực tế |
| `data.dstuser` / `data.srcuser`, `full_log`, `rule.*`, MITRE, signature, process chi tiết và `stats.*` | Wazuh/EVE các path ở mục 5 | Identity, rule metadata, text hoặc counter host tích lũy | Theo subtype | DROP mặc định khỏi behavior, `rule.*` xem mục 8; xử lý theo allowlist |
| `episode_id`, `kind`, `scenario`, `success`, `tool`, lịch collect, run/capture | `ground_truth.csv`, `run.json` | Annotation offline | Sau đối chiếu/adjudication | MISSING tại điểm inference, metadata-only |
| Toàn bộ SSH authentication events, benign được xác nhận, nhãn analyst, `_index` | Export auth logs/archives, annotation và indexer được phép | Cần chứng cứ liên kết với capture mới | UNKNOWN | UNVERIFIED. `alerts.json` chỉ thể hiện alert SSH, EVE `ssh` là metadata giao thức |

**VERIFIED archive.** Mỗi ô là `số record / N (phần trăm)` có giá trị; riêng contract yêu cầu đúng kiểu/miền. `candidate_flow_6` và `candidate_counters_4` đo sự hiện diện/kiểu field, contract flow còn cần gate `event_type=flow`. `candidate_triage_3` đo `rule.level + rule.firedtimes + decoder.name`. `stats` là control plane và không đi vào route scoring. Snapshot scope là phần đã parse trực tiếp sau bỏ prefix. Tên `src_ip`/`src_port` ở Wazuh là `data.src_ip`/`data.src_port`, không tính SSH alias.

### Envelope mạng / flow

| Subtype/scope | N | `proto` | `app_proto` | `src_ip` | `dest_ip` | `src_port` | `dest_port` | `flow.pkts_toserver` | `flow.pkts_toclient` | `flow.bytes_toserver` | `flow.bytes_toclient` | `flow.age` | `candidate_counters_4` | `candidate_flow_6` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| raw/alert | 145 | 145 (100.00%) | 70 (48.28%) | 145 (100.00%) | 145 (100.00%) | 141 (97.24%) | 141 (97.24%) | 145 (100.00%) | 145 (100.00%) | 145 (100.00%) | 145 (100.00%) | 0 (0.00%) | 145 (100.00%) | 0 (0.00%) |
| raw/anomaly | 12 | 12 (100.00%) | 0 (0.00%) | 12 (100.00%) | 12 (100.00%) | 12 (100.00%) | 12 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/dns | 6 | 6 (100.00%) | 0 (0.00%) | 6 (100.00%) | 6 (100.00%) | 6 (100.00%) | 6 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/fileinfo | 37 | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/flow | 125,628 | 125,628 (100.00%) | 745 (0.59%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,623 (100.00%) | 125,623 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) |
| raw/http | 37 | 37 (100.00%) | 0 (0.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/mdns | 23 | 23 (100.00%) | 0 (0.00%) | 23 (100.00%) | 23 (100.00%) | 23 (100.00%) | 23 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/snmp | 10 | 10 (100.00%) | 0 (0.00%) | 10 (100.00%) | 10 (100.00%) | 10 (100.00%) | 10 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/ssh | 66 | 66 (100.00%) | 0 (0.00%) | 66 (100.00%) | 66 (100.00%) | 66 (100.00%) | 66 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/tftp | 13 | 13 (100.00%) | 0 (0.00%) | 13 (100.00%) | 13 (100.00%) | 13 (100.00%) | 13 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/tls | 38 | 38 (100.00%) | 0 (0.00%) | 38 (100.00%) | 38 (100.00%) | 38 (100.00%) | 38 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/wazuh/sshd | 788 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/wazuh/suricata | 146 | 146 (100.00%) | 70 (47.95%) | 146 (100.00%) | 146 (100.00%) | 142 (97.26%) | 142 (97.26%) | 146 (100.00%) | 146 (100.00%) | 146 (100.00%) | 146 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/alert | 130 | 130 (100.00%) | 70 (53.85%) | 130 (100.00%) | 130 (100.00%) | 130 (100.00%) | 130 (100.00%) | 130 (100.00%) | 130 (100.00%) | 130 (100.00%) | 130 (100.00%) | 0 (0.00%) | 130 (100.00%) | 0 (0.00%) |
| raw_episode_tail/anomaly | 12 | 12 (100.00%) | 0 (0.00%) | 12 (100.00%) | 12 (100.00%) | 12 (100.00%) | 12 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/dns | 6 | 6 (100.00%) | 0 (0.00%) | 6 (100.00%) | 6 (100.00%) | 6 (100.00%) | 6 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/fileinfo | 37 | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/flow | 109,544 | 109,544 (100.00%) | 732 (0.67%) | 109,544 (100.00%) | 109,544 (100.00%) | 109,539 (100.00%) | 109,539 (100.00%) | 109,544 (100.00%) | 109,544 (100.00%) | 109,544 (100.00%) | 109,544 (100.00%) | 109,544 (100.00%) | 109,544 (100.00%) | 109,544 (100.00%) |
| raw_episode_tail/http | 37 | 37 (100.00%) | 0 (0.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/mdns | 23 | 23 (100.00%) | 0 (0.00%) | 23 (100.00%) | 23 (100.00%) | 23 (100.00%) | 23 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/snmp | 10 | 10 (100.00%) | 0 (0.00%) | 10 (100.00%) | 10 (100.00%) | 10 (100.00%) | 10 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/ssh | 29 | 29 (100.00%) | 0 (0.00%) | 29 (100.00%) | 29 (100.00%) | 29 (100.00%) | 29 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/tftp | 13 | 13 (100.00%) | 0 (0.00%) | 13 (100.00%) | 13 (100.00%) | 13 (100.00%) | 13 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/tls | 38 | 38 (100.00%) | 0 (0.00%) | 38 (100.00%) | 38 (100.00%) | 38 (100.00%) | 38 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/wazuh/sshd | 731 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/wazuh/suricata | 134 | 134 (100.00%) | 70 (52.24%) | 134 (100.00%) | 134 (100.00%) | 130 (97.01%) | 130 (97.01%) | 134 (100.00%) | 134 (100.00%) | 134 (100.00%) | 134 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/alert | 607 | 607 (100.00%) | 374 (61.61%) | 607 (100.00%) | 607 (100.00%) | 471 (77.59%) | 471 (77.59%) | 607 (100.00%) | 607 (100.00%) | 607 (100.00%) | 607 (100.00%) | 0 (0.00%) | 607 (100.00%) | 0 (0.00%) |
| snapshot_explicit/anomaly | 12 | 12 (100.00%) | 0 (0.00%) | 12 (100.00%) | 12 (100.00%) | 12 (100.00%) | 12 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/dhcp | 3 | 3 (100.00%) | 0 (0.00%) | 3 (100.00%) | 3 (100.00%) | 3 (100.00%) | 3 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/dns | 75 | 75 (100.00%) | 0 (0.00%) | 75 (100.00%) | 75 (100.00%) | 75 (100.00%) | 75 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/fileinfo | 209 | 209 (100.00%) | 209 (100.00%) | 209 (100.00%) | 209 (100.00%) | 209 (100.00%) | 209 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/flow | 154,380 | 154,380 (100.00%) | 2,393 (1.55%) | 154,380 (100.00%) | 154,380 (100.00%) | 151,596 (98.20%) | 151,596 (98.20%) | 154,380 (100.00%) | 154,380 (100.00%) | 154,380 (100.00%) | 154,380 (100.00%) | 154,380 (100.00%) | 154,380 (100.00%) | 154,380 (100.00%) |
| snapshot_explicit/http | 209 | 209 (100.00%) | 0 (0.00%) | 209 (100.00%) | 209 (100.00%) | 209 (100.00%) | 209 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/mdns | 16,469 | 16,469 (100.00%) | 0 (0.00%) | 16,469 (100.00%) | 16,469 (100.00%) | 16,469 (100.00%) | 16,469 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/snmp | 10 | 10 (100.00%) | 0 (0.00%) | 10 (100.00%) | 10 (100.00%) | 10 (100.00%) | 10 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/ssh | 169 | 169 (100.00%) | 0 (0.00%) | 169 (100.00%) | 169 (100.00%) | 169 (100.00%) | 169 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/tftp | 13 | 13 (100.00%) | 0 (0.00%) | 13 (100.00%) | 13 (100.00%) | 13 (100.00%) | 13 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/tls | 214 | 214 (100.00%) | 0 (0.00%) | 214 (100.00%) | 214 (100.00%) | 214 (100.00%) | 214 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/wazuh/other | 174 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/wazuh/sshd | 921 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/wazuh/suricata | 185 | 185 (100.00%) | 89 (48.11%) | 185 (100.00%) | 185 (100.00%) | 179 (96.76%) | 179 (96.76%) | 185 (100.00%) | 185 (100.00%) | 185 (100.00%) | 185 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| embedded_eve/alert | 143 | 143 (100.00%) | 69 (48.25%) | 143 (100.00%) | 143 (100.00%) | 141 (98.60%) | 141 (98.60%) | 143 (100.00%) | 143 (100.00%) | 143 (100.00%) | 143 (100.00%) | 0 (0.00%) | 143 (100.00%) | 0 (0.00%) |

### Ứng dụng và rule

| Subtype/scope | N | `http.http_method` | `http.status` | `http.length` | `tls.version` | `rule.id` | `rule.level` | `rule.firedtimes` | `rule.groups` | `rule.mitre.id` | `candidate_triage_3` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| raw/alert | 145 | 37 (25.52%) | 37 (25.52%) | 37 (25.52%) | 32 (22.07%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/anomaly | 12 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/dns | 6 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/fileinfo | 37 | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/flow | 125,628 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/http | 37 | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/mdns | 23 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/snmp | 10 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/ssh | 66 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/tftp | 13 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/tls | 38 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 38 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw/wazuh/sshd | 788 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 788 (100.00%) | 788 (100.00%) | 788 (100.00%) | 788 (100.00%) | 724 (91.88%) | 788 (100.00%) |
| raw/wazuh/suricata | 146 | 37 (25.34%) | 37 (25.34%) | 37 (25.34%) | 32 (21.92%) | 146 (100.00%) | 146 (100.00%) | 146 (100.00%) | 146 (100.00%) | 143 (97.95%) | 146 (100.00%) |
| raw_episode_tail/alert | 130 | 37 (28.46%) | 37 (28.46%) | 37 (28.46%) | 32 (24.62%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/anomaly | 12 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/dns | 6 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/fileinfo | 37 | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/flow | 109,544 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/http | 37 | 37 (100.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/mdns | 23 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/snmp | 10 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/ssh | 29 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/tftp | 13 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/tls | 38 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 38 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| raw_episode_tail/wazuh/sshd | 731 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 731 (100.00%) | 731 (100.00%) | 731 (100.00%) | 731 (100.00%) | 671 (91.79%) | 731 (100.00%) |
| raw_episode_tail/wazuh/suricata | 134 | 37 (27.61%) | 37 (27.61%) | 37 (27.61%) | 32 (23.88%) | 134 (100.00%) | 134 (100.00%) | 134 (100.00%) | 134 (100.00%) | 131 (97.76%) | 134 (100.00%) |
| snapshot_explicit/alert | 607 | 147 (24.22%) | 147 (24.22%) | 147 (24.22%) | 207 (34.10%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/anomaly | 12 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/dhcp | 3 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/dns | 75 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/fileinfo | 209 | 209 (100.00%) | 209 (100.00%) | 209 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/flow | 154,380 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/http | 209 | 209 (100.00%) | 209 (100.00%) | 209 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/mdns | 16,469 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/snmp | 10 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/ssh | 169 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/tftp | 13 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/tls | 214 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 214 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| snapshot_explicit/wazuh/other | 174 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 174 (100.00%) | 174 (100.00%) | 174 (100.00%) | 174 (100.00%) | 91 (52.30%) | 174 (100.00%) |
| snapshot_explicit/wazuh/sshd | 921 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 921 (100.00%) | 921 (100.00%) | 921 (100.00%) | 921 (100.00%) | 838 (90.99%) | 921 (100.00%) |
| snapshot_explicit/wazuh/suricata | 185 | 37 (20.00%) | 37 (20.00%) | 37 (20.00%) | 32 (17.30%) | 185 (100.00%) | 185 (100.00%) | 185 (100.00%) | 185 (100.00%) | 163 (88.11%) | 185 (100.00%) |
| embedded_eve/alert | 143 | 37 (25.87%) | 37 (25.87%) | 37 (25.87%) | 32 (22.38%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |

| Raw Wazuh subtype | Path | N | Có giá trị | Coverage | Dtype=count |
| --- | --- | --- | --- | --- | --- |
| wazuh/sshd | `data.srcip` | 788 | 720 | 91.37% | str=720 |
| wazuh/sshd | `data.srcport` | 788 | 534 | 67.77% | str=534 |
| wazuh/sshd | `decoder.name` | 788 | 788 | 100.00% | str=788 |
| wazuh/sshd | `predecoder.program_name` | 788 | 788 | 100.00% | str=788 |
| wazuh/sshd | `agent.id` | 788 | 788 | 100.00% | str=788 |
| wazuh/suricata | `data.timestamp` | 146 | 146 | 100.00% | str=146 |
| wazuh/suricata | `data.flow_id` | 146 | 146 | 100.00% | str=146 |
| wazuh/suricata | `full_log` | 146 | 143 | 97.95% | str=143 |
| wazuh/suricata | `decoder.name` | 146 | 146 | 100.00% | str=146 |
| wazuh/suricata | `agent.id` | 146 | 146 | 100.00% | str=146 |

**Ứng viên ký hợp đồng**. Triage v0 dùng ba field trực tiếp ở trên, đánh giá baseline severity riêng và biến thể hành vi dùng họ decoder + causal counts. Behavior detector tương lai chỉ chấp nhận `event_type=flow` với sáu field `proto` + năm counter/age, và tùy chọn `app_proto`, ratio, windows sau ablation. Tách null, field vắng, zero thật và unsupported. Với mandatory field thiếu, skip score và đếm coverage. Snapshot alert coverage chỉ dùng kiểm tra lịch sử và khác biệt schema, không xác lập SLA live.

## 11. Split Feasibility & Proposed Split

**VERIFIED dry run.** Split temporal *trong mỗi kịch bản*, 11/4/4 group (57,9%/21,1%/21,1%). Quarantine R105 vì mốc collect lỗi. Dữ liệu chỉ có một ngày và cùng lab; thứ tự thời gian toàn cục strict sẽ làm mất lớp do chạy theo block. Đếm dòng trong `[start,collect_end)` theo timestamp producer. Nhãn cột scenario là của run, số dòng là lượng telemetry chứ chưa có target event. Scan validation không có alert; test scan có alert nhưng không có SID match kỳ vọng. R102 giữ ở train thử và cần reclip/xác minh. Các mẫu 70/15/15 thực sự khả thi cần thêm group độc lập.

| Split | Scenario manifest | Run | Run groups | EVE records | EVE flow | Wazuh alerts | SID match |
| --- | --- | --- | --- | --- | --- | --- | --- |
| test | brute_force_ssh | R205 | 1 | 20 | 5 | 38 | 4 |
| test | c2_googleapis_beacon | R405 | 1 | 77 | 8 | 2 | 2 |
| test | http_get_beaconing | R305 | 1 | 70 | 7 | 7 | 7 |
| test | network_service_scanning | R104 | 1 | 683 | 596 | 1 | 0 |
| test | Tổng | R104, R205, R305, R405 | 4 | 850 | 616 | 48 | 13 |
| train | brute_force_ssh | R201, R202, R203 | 3 | 93 | 31 | 351 | 29 |
| train | c2_googleapis_beacon | R401, R402, R403 | 3 | 177 | 22 | 20 | 20 |
| train | http_get_beaconing | R301, R302, R303 | 3 | 196 | 23 | 22 | 22 |
| train | network_service_scanning | R101, R102 | 2 | 108961 | 108807 | 60 | 60 |
| train | Tổng | R101, R102, R201, R202, R203, R301, R302, R303, R401, R402, R403 | 11 | 109427 | 108883 | 453 | 131 |
| validation | brute_force_ssh | R204 | 1 | 60 | 21 | 342 | 25 |
| validation | c2_googleapis_beacon | R404 | 1 | 62 | 11 | 10 | 10 |
| validation | http_get_beaconing | R304 | 1 | 60 | 8 | 8 | 8 |
| validation | network_service_scanning | R103 | 1 | 20 | 5 | 0 | 0 |
| validation | Tổng | R103, R204, R304, R404 | 4 | 202 | 45 | 360 | 43 |

**VERIFIED overlap** bằng canonical JSON/BLAKE2b-128, hoặc projection định nghĩa trong `dataset_checks.py`. Flow behavior equality dùng `proto`, `app_proto`, 4 counter, `age`, `state`, không phải bằng chứng hai record là cùng event. Counts hai phía có thể khác vì projection nhiều-một.

| Source / method / splits | Distinct shared keys | Shared left rows | Shared right rows | N left | N right |
| --- | --- | --- | --- | --- | --- |
| alerts/exact/train/test | 0 | 0 | 0 | 453 | 48 |
| alerts/exact/train/validation | 0 | 0 | 0 | 453 | 360 |
| alerts/exact/validation/test | 0 | 0 | 0 | 360 | 48 |
| alerts/ignore_id_timestamp/train/test | 0 | 0 | 0 | 453 | 48 |
| alerts/ignore_id_timestamp/train/validation | 0 | 0 | 0 | 453 | 360 |
| alerts/ignore_id_timestamp/validation/test | 0 | 0 | 0 | 360 | 48 |
| eve/exact/train/test | 0 | 0 | 0 | 109427 | 850 |
| eve/exact/train/validation | 0 | 0 | 0 | 109427 | 202 |
| eve/exact/validation/test | 0 | 0 | 0 | 202 | 850 |
| flow/behavior_equal/train/test | 4 | 42 | 15 | 108883 | 616 |
| flow/behavior_equal/train/validation | 10 | 1074 | 29 | 108883 | 45 |
| flow/behavior_equal/validation/test | 4 | 17 | 15 | 45 | 616 |

**VERIFIED interval check.** Giao các cửa sổ collect có mốc hợp lệ: R103/R104 24 s. Các khoảng cách không quá 120 s xuyên split: 0. Trước fit chính thức, purge phần thời gian chung và embargo cho mọi feature state qua ranh giới; số ở bảng là dry run trước purge.

Đoạn giao chứa 0 record raw ở R103 và 3 record `stats` ở R104.

**INFERRED** Quy trình khi có nhãn độc lập mới. Split theo day/site/capture và episode/incident ID. Ưu tiên test lấy từ ít nhất một ngày và capture ngoài train, có cả dương/âm ở mọi tập. Hướng đến 70/15/15 bằng group rồi kiểm số nhãn, không ép tỷ lệ dòng. Nếu có nhiều agent/site, giữ một site/host mới làm stress test riêng. Nếu chỉ có một episode cho một lớp trong validation hoặc test, báo độ bất định và không chốt multiclass deployment. Tránh shared windows qua split. Purge ít nhất lookback 60 s cộng watermark/late allowance nếu cùng luồng thời gian, reset state hoặc warm-up không dùng feature từ tập khác. Group endpoint/flow ID trong cùng capture nếu dùng flow dài. Exact dedup sau canonicalization theo phạm vi nguồn, giữ các lần thực sự lặp. Loại clone xuyên tập trước khi khóa test. Nhãn ít thì group-fold trên train/validation và test future giữ nguyên.

## 12. Memory & Computational Feasibility

**VERIFIED audit peak RSS** 80,264 KiB (78.4 MiB) script chính trong 249.58 s (108.78 s raw); 45,360 KiB (44.3 MiB) split/phục hồi trong 41.76 s; 20,680 KiB trong 17.27 s kiểm tra array paths. RSS gồm Python, bounded hashes và dữ liệu thống kê, không phải RAM training.

**ESTIMATED** `N × D × 4 B`, dense float32. `D=24` là ngân sách giả định cho triage đã mã hóa (decoder categories + causal counts + số hữu hạn missing flags), `D=16` cho flow. Số row là trần chọn feature, chưa có label event. Solver có thể chuyển float64 và nhân bản matrix. Dùng 2–4 lần matrix làm khoảng dự trù biến đổi/solver đơn giản, cộng runtime, categorical encoding, buffers và model. Đo lại RSS để kiểm thỏa ngân sách.

| Population giả định | N | D | Dtype | Bytes | MiB input |
| --- | --- | --- | --- | --- | --- |
| Pilot Wazuh, trần tất cả raw alert | 934 | 24 | float32 | 89,664 | 0.09 |
| Raw EVE flow toàn corpus | 125,628 | 16 | float32 | 8,040,192 | 7.67 |
| Snapshot EVE lớn nhất, giả định mọi record là row | 188,460 | 16 | float32 | 12,061,440 | 11.50 |
| Nhầm ghép mọi bản snapshot EVE | 3,596,155 | 16 | float32 | 230,153,920 | 219.49 |
| ETL batch | 10,000 | 24 | float32 | 960,000 | 0.92 |
| Inference batch | 512 | 24 | float32 | 49,152 | 0.05 |

Flow dry run chứa 109,544 row, riêng train scan 108,807 (99.33% tổng flow). Matrix flow raw có thể vừa RAM. Ngân sách thực tế bị chi phối bởi chất lượng nhãn, mất cân bằng nhóm và kiểu dữ liệu khi parse/split. Full training trên ma trận đã chọn nhỏ khả thi về RAM dự kiến. Full snapshot không có lợi ích làm nguồn training độc lập.

Ở giai đoạn training được duyệt, dùng 1 worker và BLAS threads=1. Đề xuất soft target ≤512 MiB RSS cho pilot triage và ≤1 GiB cho thử nghiệm flow offline trên máy audit khi còn ≥3 GiB MemAvailable. RSS phải đo lại khi parser, mã hóa, dữ liệu train và model cùng hiện diện. Float32 cho input, dtype nội bộ solver cần đo. Bảng point-in-time ghi shard theo group, tránh dataframe toàn phần, PCA/one-hot toàn bộ text hoặc materialize snapshot. Với flow dùng shard train-only cân bằng theo group/lớp hoặc trọng số nhóm để một run áp đảo không quyết định toàn bộ loss. Validation/test giữ phân bố capture thật. `SGDClassifier(loss="log_loss", random_state=...)` sử dụng `partial_fit` theo batch 2.000–10.000, toàn bộ lớp rõ ngay batch đầu; scaler fit từ train-only (pass riêng) rồi freeze, thứ tự shard cố định, checkpoint atomic. Logistic Regression batch thích hợp trước khi corpus lớn. Tree nhỏ `max_depth` 3–5 là ứng viên thứ hai có kiểm RAM. Random Forest chỉ thử sau baseline nếu giá trị gia tăng rõ, `n_jobs=1`, bounded depth, số tree và leaf; không có `partial_fit`. Không có benchmark training hoặc latency trong audit này.

## 13. Candidate ML Tasks & Models

| Hạng khả thi | Bài toán và đơn vị | Target / dữ liệu còn thiếu | Feature và leakage | Split / baseline / model / giới hạn |
|---|---|---|---|---|
| 1, CONDITIONAL GO | Alert triage, một alert Wazuh hoặc nhóm alert của một incident cùng cửa sổ causal | Analyst đánh dấu `actionable`/`not_actionable`, ghi `uncertain` và hold-out adjudicator. Có thể dùng SID match để chọn mẫu review, không dùng làm target triển khai | Decoder, causal counts; level và firedtimes tách làm baseline/ablation. Bỏ identifiers, text, signature, MITRE khi đánh giá độc lập | Group incident/capture/time. Baseline severity + shortlist cố định và base-rate. Logistic Regression L2 hoặc SGD log-loss; optional decision tree nhỏ. Chi phí thấp. Chỉ đo ưu tiên trong alert đã phát; nguồn ngoài alerts nằm ngoài phạm vi |
| 2, NO-GO hiện tại | Binary detection, cuối flow hoặc causal EVE window | Positive và negative có xác nhận ở cùng unit. Có 20 attack episode; chưa có benign được kiểm chứng và chưa có mapping event độc lập | EVE sáu field contract, hướng, count/ratios causal. Cấm rule/path/schedule/identity. Flow timeout hạn chế phát hiện sớm | Group capture/ngày/site. Majority baseline và heuristic flow nếu cùng ground truth; logistic/SGD, tree nhỏ nếu cần. Chi phí ETL vừa, đánh giá FPR chỉ khi có true negatives |
| 3, NO-GO hiện tại | Multiclass benign + bốn kỹ thuật, theo episode/window có telemetry đồng nhất | Chỉ có scenario lab, không benign, lịch một ngày; lớp scan không có alert ở một validation run và rule-match rỗng ở test scan | Feature behavior để tránh signature proxy, tách SSH host auth với network EVE. Thử ablation protocol-only | Chỉ báo lab diagnostic 4-way trên group nếu có nhãn window/episode, đơn vị thống nhất. Baseline majority/protocol-only, Logistic đa lớp/SGD. Macro-F1 và recall từng lớp; không tuyên bố generalization |
| 4, NO-GO hiện tại | Anomaly detection theo host/window | Cần nhiều benign baseline tin cậy, nhiều giờ/ngày, loại nhiễm episode có bằng chứng | Rate và distribution causal theo nguồn. Không lấy histogram cả corpus để define normal | Train benign theo ngày, validation có negatives và positives, future test. Baseline robust median/MAD hoặc percentile train-only; Isolation Forest trên mẫu group-aware nếu đủ dữ liệu. Chi phí cao ở khâu xác minh nguồn, drift dễ tạo báo giả |

Fallback ưu tiên là replay schema coverage và rule/severity baseline với log unsupported, bỏ cột score ML khi chưa qua gate. Hai phương án triage/detection đều đánh giá sự kiện hiện tại hoặc alert đã phát. Forecasting tương lai sẽ cần target và split thiết kế riêng.

## 14. Recommended Evaluation & SIEM Inference Plan

1. **Offline**. Chốt dataset manifest bất biến ghi SHA-256, contract phiên bản, source subtype, event time, arrival time nếu có, nhãn, unit và group. Xây bảng dẫn xuất ở thư mục mới ngoài dữ liệu nguồn bằng script đọc streaming. Quarantine R105, lọc lại R102 theo mốc manifest có kiểm chứng và hạn chế trọng số từng run. Lấy Wazuh route làm pilot, không join EVE để điền missing. Review alert theo incident, ngẫu nhiên trong strata source/level/run để lấy cả lớp ít gặp; reviewer ghi bằng chứng và đối chiếu conflict. Giữ exact identity chỉ ở manifest nội bộ. Freeze split file và seed trước fit. Features dùng allowlist và cùng code offline/online. Fit preprocessing và class weights từ train. So sánh baseline và ứng viên trên validation, chọn threshold theo ngân sách review hoặc precision floor đã chốt. Khóa test trước threshold selection.
2. **Evaluation**. Báo support/event/incident theo lớp và nhóm, confusion matrix, precision/recall mỗi lớp, Macro-F1, PR-AUC, FPR nếu có ground truth nhị phân phù hợp, precision@K/recall@K và workload alerts/ngày cho triage. Báo unknown và số lượng bị từ chối tách khỏi mẫu số có score, và end-to-end coverage trên toàn bộ input. Báo per-source breakdown. Dùng CI theo group nếu đủ nhóm, ghi số nhóm khi CI thiếu tin cậy. So sánh rule-only, AI-only và hybrid chỉ trên cùng unit, telemetry, label set, time cutoff và coverage. Trường `not_actionable` dùng FPR triage, không đồng nhất với false alarms của detector mạng.
3. **Online**. Adapter đọc alert đã được phép qua export/file/stream riêng rồi replay từng dòng cùng schema với `raw/*/alerts.json`. Xác minh `_index` và `data` typing nếu đi bằng indexer. Giữ checkpoint `source/path inode+offset` hoặc `search_after`/document ID theo thứ tự ổn định, xoay file và idempotency bằng khóa nguồn+ID. Batch 128–512 hoặc flush mỗi 1 s tùy cái đến trước, một worker, queue ≤4 batch. Sắp theo event time đến mức watermark đã đo hoặc đánh dấu late, tuyệt đối không backfill vào feature đã score. Với mọi subtype không khớp contract ghi lý do và dùng baseline. Causal state có giới hạn, TTL và `cold_start`. Khi backlog vượt ngưỡng, persist offset và dùng baseline trong lúc catch-up. Giám sát queue age, overflow và event drops. Ghi score/model version/coverage vào stream hoặc file sidecar, không ghi đè alert hay đổi cấu hình SIEM. Hiển thị Dashboard qua đường được phê duyệt sau pilot.
4. **Replay độc lập**. Xin export log gần đây kèm timestamp, `_index`/producer metadata, schema và annotation. Báo peak RSS, GiB disk, model artifact size, latency p50/p95 end-to-end và riêng scoring, throughput, coverage, cold-start và replay dưới rotation/backlog. Monotonic clock cho latency của pipeline, không dùng hiệu UTC event→alert làm inference latency. Chính sách tải artifact có version, digest và nguồn đáng tin. Không có số performance model hoặc latency đo trong cuộc kiểm toán này.

## 15. Five-day Roadmap

| Ngày | Task | Deliverable | Gate | Fallback |
|---|---|---|---|---|
| 1 | Xác minh route alert, `_index`, timezone, contract 3 field, xin mẫu benign/actionable, sửa manifest dẫn xuất R105/R102 | Snapshot manifest audit, export đã redact, annotation rubric/owner | Có replay Wazuh mới và đường dẫn được cấp quyền, có kế hoạch hai nhãn độc lập | Chỉ dựng read-only schema replay |
| 2 | Adjudicate hai nhãn trên nhiều group, lập split, tính baseline và ETL causal | Nhãn dẫn xuất/version, split manifest, coverage và baseline | Đủ dương/âm theo split; test ngoài capture train. Báo số và ngưỡng phù hợp workload | Mở rộng review; giữ rule/severity baseline nếu chưa đủ |
| 3 | Train offline logistic/SGD, fit trên train, chọn threshold trên validation | Cuối ngày 3 nếu qua gate có artifact model + preprocessing + contract + threshold/hash | Baseline comparison, validation có support và kết quả đạt tiêu chí được chốt trước | Xuất artifact rule baseline và adapter replay, không đóng gói model chưa qua gate |
| 4 | Chạy test khóa và replay mới, kiểm RAM/CPU/backlog | Bảng metric/coverage/throughput/RSS và trace unsupported | Test có nhãn độc lập, schema replay đạt contract và ngân sách | Chỉ báo schema/operational metrics và phạm vi mẫu |
| 5 | Shadow scoring ở nơi được phép, handoff và kiểm rollback | Tài liệu vận hành, version pin, checkpoint replay, dashboard sidecar nếu được phép | Nguồn đã cấp quyền và owner nhận kết quả | Demo offline replay, pipeline và báo cáo blockers |

## 16. Open Questions & Blockers

| Mức | Chưa xác định / vấn đề | Bằng chứng cần bổ sung và tiêu chí |
|---|---|---|
| P0 | Triage chưa có nhãn actionable độc lập | Xuất alert mới đã ẩn danh theo nhiều capture/ngày có cả actionable và not actionable; rubric, annotation join key, người adjudicate, bằng chứng và `unknown`. Phải có hai lớp trong train/val/test trước fit |
| P0 | Detection không có benign hay event mapping đáng tin | Thu EVE `flow,http,tls,ssh,alert` cùng dòng thời gian, SSH auth raw nếu muốn behavior SSH, hoạt động benign có xác nhận và incident/episode clock đồng bộ. Ghi sensor, capture ID, host role, thời điểm thực thi, xuất hiện và độ trễ. Chốt denominator theo telemetry |
| P0 | Nguồn live/Index chưa xác minh | Export mẫu mới có `_index`, mapping `timestamp`, `_id`, `rule.*`, `decoder.*`, `agent.id`, `data.*`, qua đường chỉ đọc được duyệt. Tách Wazuh alerts với archives và mẫu EVE trực tiếp. Kiểm coverage cùng contract |
| P1 | R105 thiếu collect end, R102 cực lệch quy mô, thử split mỏng | Owner xác nhận mốc kết thúc và lý do R102 khác biệt; ghi manifest dẫn xuất và kiểm cross-split overlap. Có thêm run/day/site trước kết luận generalization |
| P1 | Thời điểm emit, timezone, rotate hoặc reset rule | Xác minh version Suricata, Wazuh, ingest pipeline/index mapping, các event_type đang bật, timeout/expiry flow, clock sync, log loss và rotation. Dùng offset explicit khi replay |
| P2 | Đích tài nguyên và ngưỡng vận hành | Chủ hệ thống xác nhận RAM/CPU, alert review budget, backlog SLO, precision floor, quyền và phương án output sidecar |

## 17. Reproducibility & Evidence

Chạy từ thư mục cha workspace `..`. Repo nguồn HEAD `fc83ff88f0b8ca26d963dc81a8ca66a43987ab14`. Chỉ script và Markdown mới được tạo trong repo, kết quả JSON tổng hợp ở `/tmp`.

```bash
git -C soc-detection-lab status --short
git -C soc-detection-lab rev-parse HEAD
git -C soc-detection-lab ls-files
free -b
df -B1 . /tmp
python3 -VV
/usr/bin/time -v python3 soc-detection-lab/audit_tools/dataset_audit.py datasets --soft-budget-mib 600 > /tmp/siem-dataset-audit.json
/usr/bin/time -v python3 -B soc-detection-lab/audit_tools/dataset_checks.py datasets > /tmp/siem-dataset-checks.json
/usr/bin/time -v python3 -B soc-detection-lab/audit_tools/dataset_checks.py datasets --arrays /tmp/siem-dataset-audit.json > /tmp/siem-dataset-arrays.json
python3 -B soc-detection-lab/audit_tools/report_tables.py /tmp/siem-dataset-audit.json /tmp/siem-dataset-checks.json /tmp/siem-dataset-arrays.json > /tmp/siem-report-tables.md
```

Run hoàn tất parse 127,612 dòng raw JSONL và 189,744 dòng snapshot trực tiếp, đếm cả prefix đã xác minh thành 3,612,948 dòng JSONL vật lý. 20 `run.json`, 20 CSV và 20 checksum manifests cũng được đọc. Hai lần chuẩn bị trước chạy hoàn tất có lỗi bộ đếm `Counter.update` và một phiên bị dừng mã 143. Bản hoàn tất thay thế bằng gán từng giá trị và profile `stats` theo bước 64. Probe ban đầu thử parse `run.json` theo từng dòng và phát hiện đây là JSON object nhiều dòng. Sandbox ban đầu báo `bwrap: loopback` và các lệnh shell cần quyền escalation. Đọc ảnh Threat Hunting qua trình xem ảnh cục bộ. Không xuất log gốc khỏi máy.

`dataset_audit.py` lấy quantile thực nghiệm trên reservoir 256 theo seed 6179; chọn dòng `stats` đầu và mỗi 64 dòng theo scope (systematic, không ngẫu nhiên). `dataset_checks.py` chọn tối đa hai record đầu tiên thuộc hai run hợp lệ khác nhau theo subtype, không có seed cho bước chọn theo thứ tự. `read_jsonl` giới hạn 4 MiB mỗi dòng, đánh dấu lỗi UTF-8/JSON, dòng trắng, padding NUL, non-object. Hai script giữ bounded digest dictionaries. Không chạy `filter_run.py` ghi output, kịch bản tấn công, truy cập live, training, hay đánh giá model. Các lệnh training và export live chưa chạy.

## 18. Handoff Summary

```json
{
  "dataset_paths": [
    "../datasets/raw/<run>/{eve.json,alerts.json,run.json,ground_truth.csv,SHA256SUMS}",
    "../datasets/snapshots/<capture>/{eve.snapshot.jsonl,alerts.snapshot.jsonl}"
  ],
  "record_counts": {
    "raw_eve": 126678,
    "raw_wazuh": 934,
    "episode": 20,
    "snapshot_eve_physical": 3596155,
    "snapshot_wazuh_physical": 16713
  },
  "sample_unit": {
    "ground_truth": "episode",
    "triage": "Wazuh alert hoặc incident group",
    "network": "emitted EVE flow"
  },
  "label_column": "ground_truth.csv.kind + ground_truth.csv.scenario; event/triage label UNKNOWN",
  "label_values": {
    "kind": [
      "attack"
    ],
    "scenario": [
      "brute_force_ssh",
      "c2_googleapis_beacon",
      "http_get_beaconing",
      "network_service_scanning"
    ],
    "success": [
      "yes",
      "no"
    ],
    "confirmed_benign": 0
  },
  "label_provenance": "Lab scenario manifest cấp episode; Wazuh SID weak suggestion; chưa có adjudication event độc lập",
  "independent_group_count": {
    "physical_run_keys": 20,
    "usable_dry_run_keys": 19,
    "episode_days": 1,
    "independent_sites_or_captures": "UNKNOWN"
  },
  "split_keys": "incident + capture/day/site + UTC; dự kiến 70/15/15, dry run 11/4/4; quarantine R105; reclip R102",
  "usable_features": {
    "triage": [
      "rule.level (baseline)",
      "rule.firedtimes (conditional)",
      "decoder.name",
      "causal counts"
    ],
    "flow": [
      "proto",
      "flow.pkts_toserver",
      "flow.pkts_toclient",
      "flow.bytes_toserver",
      "flow.bytes_toclient",
      "flow.age"
    ]
  },
  "incompatible_features": [
    "flow completion counters from Wazuh alerts",
    "ground_truth and run metadata at inference",
    "identity/signatures/text/MITRE for behavioral detection"
  ],
  "inference_source": "Wazuh alert stream đã xác minh qua export mới; EVE trực tiếp khi làm flow; live index UNKNOWN",
  "feature_coverage": {
    "raw_flow_6": [
      125628,
      125628
    ],
    "raw_triage_3": [
      934,
      934
    ],
    "live": "UNKNOWN"
  },
  "available_ram": {
    "initial_bytes": 3480088576,
    "actual_inference_host": "UNKNOWN"
  },
  "recommended_task": "Actionable alert triage, conditional on independent adjudication with positive and negative groups",
  "recommended_model_candidates": [
    "L2 Logistic Regression",
    "SGDClassifier log-loss partial_fit",
    "small DecisionTree after baseline"
  ],
  "fallback": "Read-only replay, schema coverage and rule/severity ranking without a learned score",
  "verdict": "CONDITIONAL GO triage; NO-GO detector, multiclass and anomaly on present labels",
  "blockers": [
    "actionable/non-actionable independent labels",
    "confirmed benign and event join for detection",
    "new replay and actual Wazuh index/source",
    "single lab/day and R105/R102 provenance"
  ]
}
```

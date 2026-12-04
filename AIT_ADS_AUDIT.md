# Kiểm toán AIT-ADS cho AI-enhanced SIEM

Ngày báo cáo **04/12/2026**. Repository `soc-detection-lab`. Đơn vị quan sát là một bản ghi alert hoặc một envelope thu thập alert. Các phép đo chỉ đọc file, tính thống kê và so khớp khóa.

**VERIFIED** là kết quả đo trên các file đã nêu hoặc hành vi đọc được từ nguồn chính thức. **INFERRED** là diễn giải dựa trên bằng chứng. **ESTIMATED** là phép xấp xỉ hoặc dự toán có giả định. **UNKNOWN** là thông tin chưa kiểm chứng.

## 1. Executive Summary

**CONDITIONAL GO** cho benchmark offline nhóm phase theo interval và kiểm parity alert Wazuh, với nhánh điều tra annotation event độc lập. Phạm vi dự án chuyển sang Security Alert Classification and Triage, AIT-ADS là ứng viên public duy nhất. UNSW-NB15 tạm ngừng.

1. **VERIFIED.** Đã đọc 2,655,821 JSON alerts ở 8 scenario, 0 lỗi JSON. 1,986,905 bản ghi Wazuh native, 306,635 EVE, 306,723 fast và 55,558 AMiner. Có 306,635 cặp EVE/fast khớp khóa.
2. **VERIFIED.** `labels.csv` có 79 phase intervals. Có 1,717,524 dòng Wazuh + Suricata trong khoảng, 882,739 ngoài khoảng, 0 nhiều khoảng và 0 thiếu clock phân tích. `dirb` chiếm 97.39% trong positive. Scenario wilson chiếm 23.88% corpus. Type `Wazuh native:31101` chiếm 60.43% Wazuh + Suricata.
3. **VERIFIED.** Archive nhỏ chính thức có 1,817,250 annotation dương. 1,817,250 dòng có annotation và khớp khi đối chiếu thứ tự, thời gian gốc theo giây, tên alert và observer. **UNKNOWN** ở mức định danh event độc lập. Dấu `-` chưa xác minh benign.
4. **VERIFIED.** Local có 934 Wazuh raw alerts và 126,678 EVE records. Schema và vocabulary giữa hai môi trường lệch đáng kể. `@timestamp` và `timestamp` cần hợp đồng clock riêng. Local phù hợp kiểm adapter và shadow replay.
5. **INFERRED.** Ưu tiên Logistic Regression với context/behavior và đối chứng rule-only, dùng split scenario. Giữ trạng thái Unsupported và abstain. Gate xác minh event labels và live Wazuh đứng trước các tuyên bố attack category, confidence thật hoặc production.

## 2. Dataset Inventory

Thư mục `../datasets/public/AIT-ADS/` có `labels.csv` và thư mục `ait_ads/` chứa 16 tệp JSON. `*.json` được kiểm từng dòng vật lý. `labels.csv` đếm cả header và dòng cuối dù thiếu ký tự xuống dòng. Thời gian trong bảng là UTC theo clock dùng đối chiếu episode.

| File | Bytes | Dòng | JSON object | Lỗi parse | Non-object | Clock UTC | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ait_ads/fox_aminer.json` | 8,879,125 | 10,581 | 10,581 | 0 | 0 | 2022-01-15T00:00:01.160000Z → 2022-01-19T23:55:16Z | `3de2f6d87c843b99dbc5ca3d5225fcd42f60938187d6391dc33d01c216fffcb4` |
| `ait_ads/fox_wazuh.json` | 491,410,473 | 462,523 | 462,523 | 0 | 0 | 2022-01-15T02:32:32Z → 2022-01-19T23:55:36Z | `e03787f1a4402b034c4c2648c0632d92c5982aecaa6146837695ca7aa3023b51` |
| `ait_ads/harrison_aminer.json` | 8,693,273 | 10,194 | 10,194 | 0 | 0 | 2022-02-04T00:00:01.880000Z → 2022-02-08T23:59:46.130000Z | `bf10cf4aae7513f02da68b6bf5221c8bdc2a7ecffde25d534455da7f1823dd92` |
| `ait_ads/harrison_wazuh.json` | 632,912,134 | 583,754 | 583,754 | 0 | 0 | 2022-02-04T00:00:07.756748Z → 2022-02-08T23:47:24Z | `6c5571aca9b55812f7497a929008a740515c9f866f026f25ddf94cc01ac1ad10` |
| `ait_ads/russellmitchell_aminer.json` | 3,411,024 | 4,056 | 4,056 | 0 | 0 | 2022-01-21T00:00:01Z → 2022-01-24T23:05:05Z | `f8f7698833836d0e24624d53981474795ec6f8991a1b33d5fb2e9e411c24752f` |
| `ait_ads/russellmitchell_wazuh.json` | 45,282,051 | 41,488 | 41,488 | 0 | 0 | 2022-01-21T00:02:27Z → 2022-01-24T23:39:13Z | `da4b882de7df765d4fbedd772a5bf892e7a440580d3654c585d6d124bfb94832` |
| `ait_ads/santos_aminer.json` | 3,634,879 | 4,266 | 4,266 | 0 | 0 | 2022-01-14T00:00:01.750000Z → 2022-01-17T23:51:42Z | `45d9e531e66b047df69dfe128548e1d8f314b8c6c2df976a026cc47709b7df9f` |
| `ait_ads/santos_wazuh.json` | 145,438,925 | 126,513 | 126,513 | 0 | 0 | 2022-01-14T00:00:09.728242Z → 2022-01-17T22:38:53Z | `df298d52ab555a75b1e6a60e80aae973e845d85ba9875d001bd2f5f4f3b5097b` |
| `ait_ads/shaw_aminer.json` | 1,944,470 | 2,243 | 2,243 | 0 | 0 | 2022-01-25T00:00:01Z → 2022-01-30T22:20:47Z | `1e18cd6b3f94ec32c72741351887f975c3157c7c271adcd5e4589617c70c161c` |
| `ait_ads/shaw_wazuh.json` | 74,755,213 | 68,539 | 68,539 | 0 | 0 | 2022-01-25T00:06:19Z → 2022-01-30T23:31:06Z | `45e34b65ce08c6a49b0ba52a4f36dbe5829d26240a2acccf8b3842201b6afca8` |
| `ait_ads/wardbeck_aminer.json` | 2,583,498 | 3,053 | 3,053 | 0 | 0 | 2022-01-19T00:00:01Z → 2022-01-23T23:59:19.170000Z | `cc4f073ff9f7bea57b17aa263d58c7cc0b4a7a3b9499cdf3491cf1510d3a98bd` |
| `ait_ads/wardbeck_wazuh.json` | 96,564,119 | 88,204 | 88,204 | 0 | 0 | 2022-01-19T00:38:02Z → 2022-01-23T23:31:13Z | `b4e483c67e4de2a20b1b559692981e912fb83f1d1831b6e1f7e5760b16fe7117` |
| `ait_ads/wheeler_aminer.json` | 10,220,678 | 12,222 | 12,222 | 0 | 0 | 2022-01-26T00:00:01Z → 2022-01-30T23:54:15Z | `aa2f2240d627f6cd37916f1ab7ad6452edf51a01f8ab831b29f9d0e2567b357e` |
| `ait_ads/wheeler_wazuh.json` | 650,679,741 | 603,939 | 603,939 | 0 | 0 | 2022-01-26T00:25:30Z → 2022-01-30T23:31:06Z | `3dbbb2da0d190eb5d0b9384a724806c1c65d170e8e84955650b778f3019e40fc` |
| `ait_ads/wilson_aminer.json` | 7,570,675 | 8,943 | 8,943 | 0 | 0 | 2022-02-03T00:00:01Z → 2022-02-08T23:50:14Z | `08f87d83a5b4095b7fc7b2fb07ed105bc3cfd5bf23ca25529f2f1b932d51613f` |
| `ait_ads/wilson_wazuh.json` | 673,722,526 | 625,303 | 625,303 | 0 | 0 | 2022-02-03T00:45:06Z → 2022-02-08T23:47:22Z | `dddc4b891425750c25bfe7fceb95f68e0dd5bd4e93f7a1d16577024703c41478` |
| `labels.csv` | 3,703 | 80 | — | — | — | xem mục 4 | `633e09b42772eabbbe5b48598220860eead60b7352efb01973fc45a5034290c0` |

| Scenario | Wazuh native | Suricata EVE | Suricata fast | Suricata other | AMiner | Tổng thực đo | Zenodo | Chênh |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| fox | 440,355 | 11,084 | 11,084 | 0 | 10,581 | 473,104 | 473,104 | 0 |
| harrison | 448,959 | 67,384 | 67,411 | 0 | 10,194 | 593,948 | 593,948 | 0 |
| russellmitchell | 23,116 | 9,186 | 9,186 | 0 | 4,056 | 45,544 | 45,544 | 0 |
| santos | 38,289 | 44,112 | 44,112 | 0 | 4,266 | 130,779 | 130,779 | 0 |
| shaw | 35,139 | 16,692 | 16,708 | 0 | 2,243 | 70,782 | 70,782 | 0 |
| wardbeck | 39,184 | 24,510 | 24,510 | 0 | 3,053 | 91,257 | 91,257 | 0 |
| wheeler | 466,636 | 68,629 | 68,674 | 0 | 12,222 | 616,161 | 616,161 | 0 |
| wilson | 495,227 | 65,038 | 65,038 | 0 | 8,943 | 634,246 | 634,246 | 0 |
| Tổng | 1,986,905 | 306,635 | 306,723 | 0 | 55,558 | 2,655,821 | 2,655,821 | 0 |

Tổng dung lượng public 2,857,706,507 bytes. **VERIFIED** JSONL/NDJSON phẳng gồm 2,655,821 object, 0 wrapper `_source` và 0 dòng JSON kiểu non-object. Tệp AMiner có cấu trúc `AnalysisComponent`, `LogData`, `AMiner`. Tệp Wazuh có các object `rule`, `agent`, `manager`, `decoder` và `data` tùy nguồn. Số công bố theo IDS là Wazuh 2,293,628, Suricata 306,635, AMiner 55,558. Nếu chỉ tính EVE là Suricata thì Wazuh + fast = **2,293,628** và Suricata EVE = **306,635**. Phân theo nguồn sự kiện với cả fast và EVE thì Suricata có **613,358** bản ghi qua Wazuh. Chênh lệch giữa hai quy ước là 306,723 dòng fast. **INFERRED** quy ước thống kê Zenodo dựa trên EVE/nhãn mô tả. [Zenodo](https://zenodo.org/records/8263181).

Local gồm 20 run, mỗi run có `alerts.json` và `eve.json` cùng manifest và metadata. So sánh compatibility sử dụng toàn bộ `alerts.json`. `eve.json` chỉ dùng đối chiếu nguồn và sự kiện. Các file snapshot nằm ngoài phép đo này.

| Run | alerts.json objects | Bytes alert | SHA-256 alert | eve.json objects | EVE alert |
| --- | --- | --- | --- | --- | --- |
| R101_scan_20261119T024745Z | 1 | 1,984 | `11f9128f9b057641249f77e5550abe18932dd40432b600c632e79c43bedb7ee2` | 1,045 | 1 |
| R102_scan_20261119T030144Z | 70 | 139,549 | `e428acda60d7c01672d6007d6cdec46b7778520015dc831f416ac8392da94e25` | 124,004 | 69 |
| R103_scan_20261119T031957Z | 0 | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 20 | 0 |
| R104_scan_20261119T032606Z | 1 | 1,422 | `b16389e4618056e6c12e63decd347e0343021d9e6cc1ce7ea5007471cd2a43b8` | 683 | 1 |
| R105_scan_20261119T033143Z | 5 | 8,060 | `a81d94c72f3df24e4cf6fd9a09d0115fd85296d081bedc9e429c5f21f3bf849b` | 52 | 5 |
| R201_brute_20261119T045634Z | 60 | 69,212 | `989c66d14643fed0cf8a36bf81f87427685c6c26171f5d7a93b1a0af122a2966` | 31 | 0 |
| R202_brute_20261119T051551Z | 112 | 128,641 | `929087f75aa420f57abc9da9178f2c5b1e0717cf3ba55a07cac490cfbeac02dd` | 41 | 0 |
| R203_brute_20261119T052004Z | 236 | 270,923 | `ef9fc5754e69b31f2d6fc34c56a443d4a5e79b128acaee33fb4f6aa44568966e` | 59 | 0 |
| R204_brute_20261119T052618Z | 342 | 393,803 | `be9339f71318bfdfed9e317eef6c26a96329958315c2e695f6e55d423d35a6d7` | 71 | 0 |
| R205_brute_20261119T053203Z | 38 | 42,941 | `b0730d34ad16bfedea6e53fc1e68fac15c09e965219612eb758c9b436e53b0a9` | 30 | 0 |
| R301_httpbeacon_20261119T072843Z | 8 | 22,854 | `9b62faf13acf44df79647bf20f0437ba9db30302611dbe3580dc7e460bdc7349` | 80 | 8 |
| R302_httpbeacon_20261119T073856Z | 7 | 19,999 | `a966343afaa7135ab80d3ef7aa31bb8b7be5a979db8b10fbc5751600518dd5d0` | 56 | 7 |
| R303_httpbeacon_20261119T074523Z | 7 | 20,002 | `bcf028eecd4d9fa43e5fe2cfd6dda679c1b9f64902f081c0dd4f806308321f55` | 60 | 7 |
| R304_httpbeacon_20261119T075342Z | 8 | 22,854 | `74695fd5b2a6636b1e64648097f4371042c0e713663c2f72836cd1805b884b2a` | 60 | 8 |
| R305_httpbeacon_20261119T080039Z | 7 | 19,999 | `03ad76f69cfa7d95691d474f63362ca1ca1bb247a0acfe2e5eca31a1f66ff1e5` | 70 | 7 |
| R401_gapis_20261119T145104Z | 5 | 16,508 | `07a6ee0dc991811d110f217905848c2acde58351f357c1b6c681bd3570a2acf8` | 50 | 5 |
| R402_gapis_20261119T145703Z | 10 | 33,156 | `a82edb29006de00ecef695970e663ac3e5e7f7356ad43025b479bb5c10b0a8f4` | 61 | 10 |
| R403_gapis_20261119T150416Z | 5 | 16,556 | `de99047ad44fe6fc31679df63904c6e9e03f889714db74db94b464af9d70c689` | 66 | 5 |
| R404_gapis_20261119T151338Z | 10 | 33,108 | `291b9f9c1dc6ba35699f20181394dfc18f5d435dd4c32963af238d2d6adcf475` | 62 | 10 |
| R405_gapis_20261119T152018Z | 2 | 6,602 | `de11a4d8fc2d3e3a3b75794a13a3116a0acbaa1541ec4337fffd3a3226814042` | 77 | 2 |

Tổng 934 bản ghi Wazuh raw, 126,678 bản ghi EVE (kể cả telemetry), 91,167,617 bytes trên 40 tệp JSONL, 0 lỗi parsing. `R103…/alerts.json` là tệp 0 bytes. `run.json` có start/end/collect-end và mô tả phiên, không có trường version của Wazuh/Suricata.

## 3. Provenance

**VERIFIED.** Zenodo v1, DOI `10.5281/zenodo.8263181`, xuất bản 18/08/2023, CC BY 4.0. AIT-ADS sinh từ dữ liệu mô phỏng AIT-LDSv2, với Wazuh chạy trên log replay, AMiner đọc log thu thập, và Suricata đã phát alert trong mô phỏng. Các file Wazuh local là NDJSON phẳng. README upstream mô tả bước xuất Elastic. Lớp wrapper thường gặp gồm `_index`, `_id` và `_source` chưa xuất hiện ở corpus này. **UNKNOWN** về các phép biến đổi giữa bản export ban đầu và JSON phát hành, quy trình tạo `@timestamp`, cùng build/ruleset đầy đủ của từng sensor. SHA-256 trong inventory định danh tệp đã kiểm. MD5 của archive gốc là checksum của tệp nén upstream. [Zenodo](https://zenodo.org/records/8263181), [README upstream đã ghim](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/README.md), [bài báo CSET 2024](https://doi.org/10.1145/3675741.3675748).

**VERIFIED.** MD5 local của `labels.csv` là `60ff33796c77fd2136c4d1a4bc841bd9`, khớp Zenodo. Đối chiếu trực tiếp bảng `phase` trong source upstream bằng AST cho 79 interval và 0 sai khác với CSV.

**Phát hiện quan trọng về event labeling.** Archive dẫn xuất chính thức `alerts_csv/alerts_csv.zip` có 3.429.496 bytes (SHA-256 `2bf1a81527a3fe15d92079a7834c9d77c5305546e15569657d2097d6294825c3`). Audit stream 8 thành viên từ archive nhỏ, giữ số đếm tổng hợp. Archive có cột `event_label` chứa annotation thực mặc dù nhánh event labeling hiện mặc định tắt trong code. So thứ tự Wazuh → AMiner trong từng scenario với thời gian gốc ở độ phân giải giây, tên alert đã chuẩn hóa theo upstream và observer. Ba trường đều phải khớp trong cột đối chiếu. Giữ provenance riêng với CSV interval. [Archive upstream](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/alerts_csv/alerts_csv.zip).

| Scenario | Archive rows | Có event label | Dấu - | Clock + name + observer khớp | Event label và ba trường khớp |
| --- | --- | --- | --- | --- | --- |
| fox | 473,104 | 419,918 | 53,186 | 473,104 (100.00%) | 419,918 |
| harrison | 593,948 | 472,062 | 121,886 | 593,948 (100.00%) | 472,062 |
| russellmitchell | 45,544 | 10,962 | 34,582 | 45,544 (100.00%) | 10,962 |
| santos | 130,779 | 36,874 | 93,905 | 130,779 (100.00%) | 36,874 |
| shaw | 70,782 | 6,061 | 64,721 | 70,782 (100.00%) | 6,061 |
| wardbeck | 91,257 | 6,099 | 85,158 | 91,257 (100.00%) | 6,099 |
| wheeler | 616,161 | 430,553 | 185,608 | 616,161 (100.00%) | 430,553 |
| wilson | 634,246 | 434,721 | 199,525 | 634,246 (100.00%) | 434,721 |

Archive có **1,817,250** dòng annotated và **838,571** dấu `-`. Tên alert khớp 2,655,821 (100.00%), observer 2,655,821 (100.00%), clock gốc theo giây 2,655,821 (100.00%). Chỉ số clock `@timestamp` hoặc detection sử dụng như đối chứng có 2,655,821 (100.00%) khớp. Có 0 dòng JSON và 0 dòng archive dư theo thứ tự sau bộ lọc upstream. Archive thiếu stable event ID, clock chỉ có giây, và không kèm bản gốc để xác nhận ground truth độc lập. **VERIFIED** là annotation upstream và kết quả căn hàng trên các trường quan sát được. **UNKNOWN** là độ chính xác của phép liên kết tới từng sự kiện khi nhiều dòng chia sẻ ba trường. Dấu `-` biểu thị thiếu annotation dương, không dùng làm benign.


| Scenario | Khóa distinct | Khóa lặp | Dòng chia sẻ khóa | Khác annotation kể cả - | Khác giữa nhãn dương |
| --- | --- | --- | --- | --- | --- |
| fox | 19,196 | 16,071 | 469,979 | 0 | 0 |
| harrison | 120,517 | 23,765 | 497,196 | 0 | 0 |
| russellmitchell | 9,984 | 8,686 | 44,246 | 0 | 0 |
| santos | 70,850 | 17,736 | 77,665 | 0 | 0 |
| shaw | 18,242 | 15,780 | 68,320 | 0 | 0 |
| wardbeck | 22,133 | 19,499 | 88,623 | 0 | 0 |
| wheeler | 56,174 | 46,593 | 606,580 | 0 | 0 |
| wilson | 64,362 | 59,254 | 629,138 | 0 | 0 |

Có **2,481,747 (93.45%)** dòng nằm trong khóa ghép lặp within-scenario. Kiểm tra thấy 0 nhóm khác annotation (kể cả dấu thiếu) và 0 nhóm khác time phase. Kết quả hỗ trợ ghép chẩn đoán theo thứ tự, đồng thời cho thấy dùng tuple trên làm khóa unique sẽ sai. Training manifest cần pin SHA-256 hai nguồn và giữ row ordinal, verify kiểu alert/source trước khi dùng annotation.

## 4. Ground Truth and Label Audit

**VERIFIED.** Header `scenario,attack,start,end`. Hai cột đầu là string categorical, hai cột sau là Unix epoch giây dạng số thập phân theo UTC. `attacktimes.py` dùng timestamp UTC và khoảng nửa mở `[start, end)`. Hàm `get_phase` trả giá trị khớp đầu tiên theo thứ tự bảng, có các cửa sổ thử nghiệm nền `false_positive_*` riêng. Chính sách audit dùng đúng CSV cho phase và dùng `outside` cho mọi khoảng ngoài CSV. Cửa sổ nền upstream phục vụ phân tích ưu tiên alert, không xác minh từng alert benign. [attacktimes.py](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/attacktimes.py).

- `analyze.py` ưu tiên `data.timestamp`, sau đó `predecoder.timestamp`, sau đó timestamp trích từ `full_log` theo nguồn log. Với AMiner dùng phần tử cuối của `LogData.DetectionTimestamp`. Script upstream giả định UTC và năm 2022 trong nhiều parser. Audit giữ offset ISO, dùng UTC/năm 2022 cho định dạng thiếu offset/năm của corpus, và nhận diện định dạng `full_log` theo nội dung. Các regex của audit tái hiện thứ tự ưu tiên. Do triển khai trích xuất riêng, parity từng dòng với parser upstream cần đối chiếu nếu benchmark yêu cầu tái lập nguyên văn. [analyze.py](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/analyze.py), [timestampExtractor.py](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/timestampExtractor.py).
- Replay dùng clock gốc để sắp lịch ghi và giữ nguyên chuỗi log. `timestamp` ở envelope Wazuh local, `@timestamp` ở AIT, timestamp gốc trong EVE/syslog và clock replay là các khái niệm riêng. Sai khác được đo dưới đây. Sự tương đồng giữa hai giá trị clock chỉ chứng minh đồng nhất số học trên các dòng đo được. [replay_logs.py](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/replay_logs.py).
- Event labeling upstream ở chế độ mặc định bị tắt. Nhánh tùy chọn đọc nhãn AIT-LDSv2 theo số dòng rồi liên kết nội dung log và cặp nguồn/host, hoặc dùng đối chiếu DNS hay tuple mạng hai chiều và chênh thời gian dưới 2 giây từ AIT-NDS cho alert Suricata. Bài báo mô tả các nhãn nguồn log được cung cấp cho một số thành phần chọn trước, nên coverage event labeling không đồng đều. AMiner ghép dòng log đầu và nguồn. Việc rút nhiều nhãn về một, log text lặp và ghép tuple/DNS vẫn cần kiểm provenance/conflict. Nhánh đó khác hoàn toàn nhãn thời gian. [analyze.py, event labeling](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/analyze.py#L163), [CSET 2024, mục 3.4](https://www.skopik.at/ait/2024_cset.pdf#page=4).
- Phân loại chất lượng gồm **Time-based weak label** cho alert khớp đúng một khoảng, **Ambiguous** cho nhiều khoảng, **Unlabeled** khi không truy được clock, **Outside attack window** khi clock hợp lệ nằm ngoài các khoảng, **Event-level verified** chỉ khi có annotation và liên kết kiểm chứng tới alert. Các bucket audit chỉ mô tả sự đồng thời. Positive của benchmark là `phase_interval_membership`. Alert bình thường vẫn có thể nằm trong một interval, còn alert tấn công có thể đến ngoài interval.

**VERIFIED.** 79 interval, 10 raw phases trên 8 scenario. Có 0 cặp overlap có độ dài dương và 62 cặp chỉ chạm biên trong cùng scenario. Không có interval lỗi dữ liệu, trùng key hay scenario thiếu file. `wheeler` thiếu interval `cracking`. Số episode độc lập dùng để split là tối đa 8 scenario chạy riêng, với 79 phase episodes có quan hệ phụ thuộc theo cùng attack chain. Timestamp CSV trải từ 2022-01-16T07:16:17Z đến 2022-02-08T11:15:01Z.

Clock chọn từ `full_log` 1,698,994, `predecoder` 594,634, `data` 306,635, `aminer_detection` 55,558. Cột `full_log có` đếm record có nội dung. Parsed kiểm trích xuất timestamp trong nội dung đó. `Δ` là clock được đo trừ clock chọn trên record có cả hai. Đối với local, ưu tiên timestamp dữ liệu có offset, sau đó timestamp envelope. Dòng syslog local thiếu năm chỉ được xem là dấu hiệu parse được về cú pháp ở predecoder phụ, không dùng làm clock gốc local.

| Corpus | Clock path | Có | Parse / N | Parse / có | Cặp | Bằng nhau / cặp | \|Δ\| ≤ 1s | Δ min → max (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AIT Wazuh/Suricata | analysis_clock | 2,600,263 | 2,600,263 (100.00%) | 100.00% | 0 | 0 (—) | 0 | — |
| AIT Wazuh/Suricata | data | 306,635 | 306,635 (11.79%) | 100.00% | 306,635 | 306,635 (100.00%) | 306,635 | 0.000000 → 0.000000 |
| AIT Wazuh/Suricata | full_log | 2,293,628 | 2,293,628 (88.21%) | 100.00% | 2,293,628 | 2,293,628 (100.00%) | 2,293,628 | 0.000000 → 0.000000 |
| AIT Wazuh/Suricata | index | 2,600,263 | 2,600,263 (100.00%) | 100.00% | 2,600,263 | 2,600,263 (100.00%) | 2,600,263 | 0.000000 → 0.000000 |
| AIT Wazuh/Suricata | predecoder | 594,634 | 594,634 (22.87%) | 100.00% | 594,634 | 594,634 (100.00%) | 594,634 | 0.000000 → 0.000000 |
| AIT Wazuh/Suricata | wazuh | 0 | 0 (0.00%) | — | 0 | 0 (—) | 0 | — |
| AMiner | aminer_detection | 55,558 | 55,558 (100.00%) | 100.00% | 55,558 | 55,558 (100.00%) | 55,558 | 0.000000 → 0.000000 |
| AMiner | aminer_event_last | 55,558 | 55,558 (100.00%) | 100.00% | 55,558 | 55,558 (100.00%) | 55,558 | 0.000000 → 0.000000 |
| AMiner | analysis_clock | 55,558 | 55,558 (100.00%) | 100.00% | 0 | 0 (—) | 0 | — |
| AMiner | index | 0 | 0 (0.00%) | — | 0 | 0 (—) | 0 | — |
| AMiner | wazuh | 0 | 0 (0.00%) | — | 0 | 0 (—) | 0 | — |
| Local alerts | analysis_clock | 934 | 934 (100.00%) | 100.00% | 0 | 0 (—) | 0 | — |
| Local alerts | data | 146 | 146 (15.63%) | 100.00% | 146 | 146 (100.00%) | 146 | 0.000000 → 0.000000 |
| Local alerts | full_log | 931 | 143 (15.31%) | 15.36% | 143 | 143 (100.00%) | 143 | 0.000000 → 0.000000 |
| Local alerts | index | 0 | 0 (0.00%) | — | 0 | 0 (—) | 0 | — |
| Local alerts | predecoder | 788 | 788 (84.37%) | 100.00% | 788 | 0 (0.00%) | 0 | -126230414.133000 → -126205211.744000 |
| Local alerts | wazuh | 934 | 934 (100.00%) | 100.00% | 934 | 788 (84.37%) | 788 | 0.000000 → 13.476754 |

| Clock thay thế AIT | Parse | Trong interval | Ngoài | Nhiều interval | Khác bucket với clock chọn |
| --- | --- | --- | --- | --- | --- |
| index | 2,600,263 | 1,717,524 | 882,739 | 0 | 0 |
| data | 306,635 | 6,018 | 300,617 | 0 | 0 |
| predecoder | 594,634 | 13,267 | 581,367 | 0 | 0 |
| full_log | 2,293,628 | 1,711,506 | 582,122 | 0 | 0 |

**UNKNOWN** timestamp replay/arrival cho từng AIT alert. Không có trường tách riêng được xác minh. Phép so sensitivity chỉ so bucket khi cả clock thay thế và clock chọn parse được. Cột parse trong bảng AIT bao gồm AMiner nhưng các clock thay thế trên không có ở AMiner.


**VERIFIED trên probe có giới hạn.** 1.000 dòng đầu mỗi tệp Wazuh AIT có prefix epoch dạng 10 chữ số trong `id`. Bảng dùng prefix trừ `@timestamp`. Trên toàn bộ 934 Wazuh alert local, 934 prefix hợp lệ và chênh với raw `timestamp` từ -0.999 đến 0.000 giây. Source Wazuh v4.9.0 serialize prefix từ `lf->time.tv_sec`. **INFERRED** prefix AIT vào 2023 phản ánh clock phía Wazuh xử lý replay, còn `@timestamp` 2022 phù hợp clock sự kiện. Chưa xác minh build của tác giả, clock Filebeat ingest và timestamp replay chính xác theo phần lẻ. Prefix chỉ dùng chẩn đoán. [Wazuh v4.9.0, serializer alert](https://github.com/wazuh/wazuh/blob/v4.9.0/src/analysisd/format/to_json.c#L45-L65).

| Scenario | Dòng probe | Cặp hợp lệ | UTC tháng của prefix | Prefix − @timestamp min / p50 / max (s) |
| --- | --- | --- | --- | --- |
| fox | 1,000 | 1,000 | 2023-06 | 43,933,238.542 / 43,933,240.000 / 43,933,241.120 |
| harrison | 1,000 | 1,000 | 2023-06 | 42,720,256.409 / 42,720,257.799 / 42,720,259.139 |
| russellmitchell | 1,000 | 1,000 | 2023-06 | 42,992,030.000 / 42,992,031.697 / 42,992,033.185 |
| santos | 1,000 | 1,000 | 2023-06 | 45,056,984.862 / 45,056,985.954 / 45,057,018.272 |
| shaw | 1,000 | 1,000 | 2023-06 | 44,694,206.856 / 44,694,207.974 / 44,694,209.226 |
| wardbeck | 1,000 | 1,000 | 2023-07 | 45,821,442.421 / 45,821,444.000 / 45,821,445.054 |
| wheeler | 1,000 | 1,000 | 2023-07 | 45,819,833.491 / 45,819,835.000 / 45,819,836.000 |
| wilson | 1,000 | 1,000 | 2023-07 | 45,824,887.278 / 45,824,888.231 / 45,824,890.007 |

## 5. Class Distribution

Các bucket sau chỉ dùng bản ghi và interval. Có 0 alert được audit gán trạng thái Event-level verified theo chuẩn đối chiếu lại với log/flow gốc. Annotation liên kết từ archive được thống kê riêng. N Wazuh + Suricata = 2,600,263, AMiner = 55,558. Tỷ lệ positive phase trong Wazuh + Suricata là 1,717,524 (66.05%). Tỷ lệ max/min trong các phase có hỗ trợ là 418,188.8:1. Cột type dùng `source:signature_id/rule.id/component`. Sàng lọc raw phase yêu cầu ít nhất 5 scenario có hỗ trợ và 50 alert trong native/EVE. Type top ≥90% kích hoạt kiểm tra template cap và unseen-type. Phase qua screen là ứng viên chẩn đoán. Quyết định training phụ thuộc episode support giữa các tập và chất lượng annotation.

| Phase/bucket | fox | harrison | russellmitchell | santos | shaw | wardbeck | wheeler | wilson | W+S | AMiner | Tất cả | % W+S |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 554 | 1,251 | 10 | 773 | 647 | 752 | 0 | 1,284 | 5,271 | 131 | 5,402 | 0.20% |
| dirb | 406,083 | 411,477 | 4,459 | 4,459 | 4,459 | 4,459 | 413,009 | 424,350 | 1,672,755 | 18,335 | 1,691,090 | 64.33% |
| dnsteal | 381 | 3,236 | 711 | 831 | 105 | 17 | 461 | 2,861 | 8,603 | 27 | 8,630 | 0.33% |
| network_scans | 323 | 296 | 8 | 104 | 3 | 3 | 643 | 190 | 1,570 | 9 | 1,579 | 0.06% |
| privilege_escalation | 10 | 49 | 6 | 22 | 19 | 13 | 25 | 22 | 166 | 205 | 371 | 0.01% |
| reverse_shell | 0 | 19 | 0 | 3 | 3 | 6 | 24 | 17 | 72 | 10 | 82 | 0.00% |
| service_scans | 140 | 769 | 167 | 90 | 1 | 56 | 141 | 171 | 1,535 | 819 | 2,354 | 0.06% |
| service_stop | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 17 | 21 | 0.00% |
| webshell | 0 | 31 | 4 | 13 | 0 | 13 | 8 | 40 | 109 | 12 | 121 | 0.00% |
| wpscan | 4,749 | 4,848 | 3,172 | 3,274 | 729 | 750 | 6,670 | 3,247 | 27,439 | 27,492 | 54,931 | 1.06% |
| outside | 50,283 | 161,774 | 32,951 | 116,944 | 62,573 | 82,135 | 182,958 | 193,121 | 882,739 | 8,501 | 891,240 | 33.95% |
| unlabeled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00% |
| ambiguous | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00% |

| Phase/bucket | W+S | Scenario có alert | Scenario có native/EVE | Episode CSV | Unique types W+S | Type top và share | Scenario top và share | Sàng lọc raw phase (native + EVE) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 5,271 | 7 | 7 | 7 | 21 | `Wazuh native:9701` 37.45% | wilson 24.36% | Ứng viên diagnostic |
| dirb | 1,672,755 | 8 | 8 | 8 | 20 | `Wazuh native:31101` 92.40% | wilson 25.37% | Thử với cap và kiểm unseen type |
| dnsteal | 8,603 | 8 | 8 | 8 | 14 | `Wazuh native:9701` 45.61% | harrison 37.61% | Ứng viên diagnostic |
| network_scans | 1,570 | 8 | 8 | 8 | 8 | `Wazuh native:9701` 15.67% | wheeler 40.96% | Ứng viên diagnostic |
| privilege_escalation | 166 | 8 | 8 | 8 | 12 | `Wazuh native:9701` 36.14% | harrison 29.52% | Ứng viên diagnostic |
| reverse_shell | 72 | 6 | 6 | 8 | 7 | `Wazuh native:9701` 33.33% | wheeler 33.33% | Hoãn vì ít scenario hoặc mẫu |
| service_scans | 1,535 | 8 | 8 | 8 | 26 | `Wazuh native:31101` 13.29% | harrison 50.10% | Ứng viên diagnostic |
| service_stop | 4 | 1 | 1 | 8 | 2 | `Suricata EVE:2027863` 50.00% | harrison 100.00% | Hoãn vì ít scenario hoặc mẫu |
| webshell | 109 | 6 | 6 | 8 | 9 | `Wazuh native:9701` 30.28% | wilson 36.70% | Ứng viên diagnostic |
| wpscan | 27,439 | 8 | 8 | 8 | 17 | `Wazuh native:31101` 91.97% | wheeler 24.31% | Thử với cap và kiểm unseen type |
| outside | 882,739 | 8 | 8 | — | 64 | `Wazuh native:9701` 30.58% | wilson 21.88% | — |
| unlabeled | 0 | 0 | 0 | — | 0 | — | — | — |
| ambiguous | 0 | 0 | 0 | — | 0 | — | — | — |

| Scenario | Phase | Start UTC | End UTC | Giây | Wazuh native | EVE | Fast | Sur. khác | AMiner | Alert count (% scenario) | Unique alert types | Label quality |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| fox | service_stop | 2022-01-17T09:04:46Z | 2022-01-17T09:04:48Z | 2 | 0 | 0 | 0 | 0 | 2 | 2 (0.00%) | 2 | Time-based weak label |
| fox | dnsteal | 2022-01-17T09:04:48Z | 2022-01-17T10:00:00Z | 3312 | 347 | 17 | 17 | 0 | 7 | 388 (0.08%) | 11 | Time-based weak label |
| fox | network_scans | 2022-01-18T11:59:00Z | 2022-01-18T12:17:00Z | 1080 | 123 | 100 | 100 | 0 | 0 | 323 (0.07%) | 5 | Time-based weak label |
| fox | service_scans | 2022-01-18T12:17:00Z | 2022-01-18T12:17:47Z | 47 | 76 | 32 | 32 | 0 | 130 | 270 (0.06%) | 17 | Time-based weak label |
| fox | wpscan | 2022-01-18T12:17:47Z | 2022-01-18T12:18:30Z | 43 | 4,749 | 0 | 0 | 0 | 4,778 | 9,527 (2.01%) | 11 | Time-based weak label |
| fox | dirb | 2022-01-18T12:18:30Z | 2022-01-18T12:38:00Z | 1170 | 406,075 | 4 | 4 | 0 | 4,481 | 410,564 (86.78%) | 18 | Time-based weak label |
| fox | webshell | 2022-01-18T12:38:00Z | 2022-01-18T12:38:30Z | 30 | 0 | 0 | 0 | 0 | 2 | 2 (0.00%) | 1 | Time-based weak label |
| fox | cracking | 2022-01-18T12:38:30Z | 2022-01-18T13:13:50Z | 2120 | 174 | 190 | 190 | 0 | 5 | 559 (0.12%) | 15 | Time-based weak label |
| fox | reverse_shell | 2022-01-18T13:13:50Z | 2022-01-18T13:14:30Z | 40 | 0 | 0 | 0 | 0 | 1 | 1 (0.00%) | 1 | Time-based weak label |
| fox | privilege_escalation | 2022-01-18T13:14:30Z | 2022-01-18T13:14:53Z | 23 | 10 | 0 | 0 | 0 | 7 | 17 (0.00%) | 9 | Time-based weak label |
| fox | outside | — | — | — | 28,801 | 10,741 | 10,741 | 0 | 1,168 | 51,451 (10.88%) | 72 | Outside attack window |
| fox | unlabeled | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Unlabeled |
| fox | ambiguous | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Ambiguous |
| harrison | network_scans | 2022-02-08T07:05:00Z | 2022-02-08T07:16:19Z | 679 | 72 | 112 | 112 | 0 | 0 | 296 (0.05%) | 7 | Time-based weak label |
| harrison | service_scans | 2022-02-08T07:16:19Z | 2022-02-08T07:28:36Z | 737 | 109 | 330 | 330 | 0 | 60 | 829 (0.14%) | 23 | Time-based weak label |
| harrison | wpscan | 2022-02-08T07:28:36Z | 2022-02-08T07:29:40Z | 64 | 4,824 | 12 | 12 | 0 | 4,861 | 9,709 (1.63%) | 17 | Time-based weak label |
| harrison | dirb | 2022-02-08T07:29:40Z | 2022-02-08T07:55:59Z | 1579 | 410,697 | 390 | 390 | 0 | 4,534 | 416,011 (70.04%) | 21 | Time-based weak label |
| harrison | webshell | 2022-02-08T07:55:59Z | 2022-02-08T07:56:37Z | 38 | 15 | 8 | 8 | 0 | 1 | 32 (0.01%) | 8 | Time-based weak label |
| harrison | cracking | 2022-02-08T07:56:37Z | 2022-02-08T08:35:59Z | 2362 | 349 | 451 | 451 | 0 | 5 | 1,256 (0.21%) | 15 | Time-based weak label |
| harrison | reverse_shell | 2022-02-08T08:35:59Z | 2022-02-08T08:36:37Z | 38 | 3 | 8 | 8 | 0 | 1 | 20 (0.00%) | 8 | Time-based weak label |
| harrison | privilege_escalation | 2022-02-08T08:36:37Z | 2022-02-08T08:37:26Z | 49 | 37 | 6 | 6 | 0 | 45 | 94 (0.02%) | 19 | Time-based weak label |
| harrison | service_stop | 2022-02-08T09:14:59Z | 2022-02-08T09:15:01Z | 2 | 0 | 2 | 2 | 0 | 2 | 6 (0.00%) | 4 | Time-based weak label |
| harrison | dnsteal | 2022-02-08T09:15:01Z | 2022-02-08T11:15:01Z | 7200 | 1,370 | 933 | 933 | 0 | 3 | 3,239 (0.55%) | 14 | Time-based weak label |
| harrison | outside | — | — | — | 31,483 | 65,132 | 65,159 | 0 | 682 | 162,456 (27.35%) | 66 | Outside attack window |
| harrison | unlabeled | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Unlabeled |
| harrison | ambiguous | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Ambiguous |
| russellmitchell | network_scans | 2022-01-24T03:01:00Z | 2022-01-24T03:56:46Z | 3346 | 8 | 0 | 0 | 0 | 0 | 8 (0.02%) | 1 | Time-based weak label |
| russellmitchell | service_scans | 2022-01-24T03:56:46Z | 2022-01-24T03:57:25Z | 39 | 79 | 44 | 44 | 0 | 200 | 367 (0.81%) | 20 | Time-based weak label |
| russellmitchell | dirb | 2022-01-24T03:57:25Z | 2022-01-24T03:57:48Z | 23 | 4,459 | 0 | 0 | 0 | 63 | 4,522 (9.93%) | 8 | Time-based weak label |
| russellmitchell | wpscan | 2022-01-24T03:57:48Z | 2022-01-24T03:58:19Z | 31 | 3,168 | 2 | 2 | 0 | 3,187 | 6,359 (13.96%) | 12 | Time-based weak label |
| russellmitchell | webshell | 2022-01-24T03:58:19Z | 2022-01-24T03:59:22Z | 63 | 0 | 2 | 2 | 0 | 1 | 5 (0.01%) | 5 | Time-based weak label |
| russellmitchell | cracking | 2022-01-24T03:59:22Z | 2022-01-24T04:36:56Z | 2254 | 8 | 1 | 1 | 0 | 4 | 14 (0.03%) | 6 | Time-based weak label |
| russellmitchell | reverse_shell | 2022-01-24T04:36:56Z | 2022-01-24T04:37:39Z | 43 | 0 | 0 | 0 | 0 | 3 | 3 (0.01%) | 3 | Time-based weak label |
| russellmitchell | privilege_escalation | 2022-01-24T04:37:39Z | 2022-01-24T04:38:13Z | 34 | 6 | 0 | 0 | 0 | 18 | 24 (0.05%) | 13 | Time-based weak label |
| russellmitchell | service_stop | 2022-01-24T13:50:38Z | 2022-01-24T13:50:40Z | 2 | 0 | 0 | 0 | 0 | 2 | 2 (0.00%) | 2 | Time-based weak label |
| russellmitchell | dnsteal | 2022-01-24T13:50:40Z | 2022-01-24T14:50:40Z | 3600 | 383 | 164 | 164 | 0 | 0 | 711 (1.56%) | 6 | Time-based weak label |
| russellmitchell | outside | — | — | — | 15,005 | 8,973 | 8,973 | 0 | 578 | 33,529 (73.62%) | 58 | Outside attack window |
| russellmitchell | unlabeled | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Unlabeled |
| russellmitchell | ambiguous | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Ambiguous |
| santos | service_stop | 2022-01-16T07:16:17Z | 2022-01-16T07:16:19Z | 2 | 0 | 0 | 0 | 0 | 3 | 3 (0.00%) | 3 | Time-based weak label |
| santos | dnsteal | 2022-01-16T07:16:19Z | 2022-01-16T08:16:19Z | 3600 | 543 | 144 | 144 | 0 | 1 | 832 (0.64%) | 11 | Time-based weak label |
| santos | network_scans | 2022-01-17T11:15:00Z | 2022-01-17T11:21:30Z | 390 | 24 | 40 | 40 | 0 | 0 | 104 (0.08%) | 5 | Time-based weak label |
| santos | service_scans | 2022-01-17T11:21:30Z | 2022-01-17T11:22:00Z | 30 | 20 | 35 | 35 | 0 | 33 | 123 (0.09%) | 16 | Time-based weak label |
| santos | dirb | 2022-01-17T11:22:00Z | 2022-01-17T11:22:21Z | 21 | 4,459 | 0 | 0 | 0 | 63 | 4,522 (3.46%) | 8 | Time-based weak label |
| santos | wpscan | 2022-01-17T11:22:21Z | 2022-01-17T11:22:58Z | 37 | 3,270 | 2 | 2 | 0 | 3,293 | 6,567 (5.02%) | 14 | Time-based weak label |
| santos | webshell | 2022-01-17T11:22:58Z | 2022-01-17T11:24:16Z | 78 | 9 | 2 | 2 | 0 | 2 | 15 (0.01%) | 7 | Time-based weak label |
| santos | cracking | 2022-01-17T11:24:16Z | 2022-01-17T11:57:35Z | 1999 | 389 | 192 | 192 | 0 | 4 | 777 (0.59%) | 15 | Time-based weak label |
| santos | reverse_shell | 2022-01-17T11:57:35Z | 2022-01-17T11:58:17Z | 42 | 3 | 0 | 0 | 0 | 1 | 4 (0.00%) | 2 | Time-based weak label |
| santos | privilege_escalation | 2022-01-17T11:58:17Z | 2022-01-17T11:58:59Z | 42 | 22 | 0 | 0 | 0 | 35 | 57 (0.04%) | 17 | Time-based weak label |
| santos | outside | — | — | — | 29,550 | 43,697 | 43,697 | 0 | 831 | 117,775 (90.06%) | 81 | Outside attack window |
| santos | unlabeled | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Unlabeled |
| santos | ambiguous | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Ambiguous |
| shaw | service_stop | 2022-01-28T21:08:00Z | 2022-01-28T21:08:02Z | 2 | 0 | 0 | 0 | 0 | 2 | 2 (0.00%) | 2 | Time-based weak label |
| shaw | dnsteal | 2022-01-28T21:08:02Z | 2022-01-28T22:08:02Z | 3600 | 105 | 0 | 0 | 0 | 0 | 105 (0.15%) | 2 | Time-based weak label |
| shaw | network_scans | 2022-01-29T14:37:00Z | 2022-01-29T14:38:37Z | 97 | 3 | 0 | 0 | 0 | 9 | 12 (0.02%) | 2 | Time-based weak label |
| shaw | service_scans | 2022-01-29T14:38:37Z | 2022-01-29T14:38:50Z | 13 | 1 | 0 | 0 | 0 | 2 | 3 (0.00%) | 2 | Time-based weak label |
| shaw | wpscan | 2022-01-29T14:38:50Z | 2022-01-29T14:39:14Z | 24 | 729 | 0 | 0 | 0 | 749 | 1,478 (2.09%) | 9 | Time-based weak label |
| shaw | dirb | 2022-01-29T14:39:14Z | 2022-01-29T14:39:40Z | 26 | 4,459 | 0 | 0 | 0 | 63 | 4,522 (6.39%) | 8 | Time-based weak label |
| shaw | webshell | 2022-01-29T14:39:40Z | 2022-01-29T14:40:01Z | 21 | 0 | 0 | 0 | 0 | 1 | 1 (0.00%) | 1 | Time-based weak label |
| shaw | cracking | 2022-01-29T14:40:01Z | 2022-01-29T15:20:10Z | 2409 | 239 | 204 | 204 | 0 | 106 | 753 (1.06%) | 14 | Time-based weak label |
| shaw | reverse_shell | 2022-01-29T15:20:10Z | 2022-01-29T15:20:50Z | 40 | 3 | 0 | 0 | 0 | 2 | 5 (0.01%) | 3 | Time-based weak label |
| shaw | privilege_escalation | 2022-01-29T15:20:50Z | 2022-01-29T15:21:12Z | 22 | 19 | 0 | 0 | 0 | 35 | 54 (0.08%) | 17 | Time-based weak label |
| shaw | outside | — | — | — | 29,581 | 16,488 | 16,504 | 0 | 1,274 | 63,847 (90.20%) | 66 | Outside attack window |
| shaw | unlabeled | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Unlabeled |
| shaw | ambiguous | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Ambiguous |
| wardbeck | service_stop | 2022-01-20T22:12:27Z | 2022-01-20T22:12:29Z | 2 | 0 | 0 | 0 | 0 | 2 | 2 (0.00%) | 2 | Time-based weak label |
| wardbeck | dnsteal | 2022-01-20T22:12:29Z | 2022-01-20T23:12:29Z | 3600 | 9 | 4 | 4 | 0 | 6 | 23 (0.03%) | 8 | Time-based weak label |
| wardbeck | network_scans | 2022-01-23T12:10:00Z | 2022-01-23T12:11:00Z | 60 | 3 | 0 | 0 | 0 | 0 | 3 (0.00%) | 1 | Time-based weak label |
| wardbeck | service_scans | 2022-01-23T12:11:00Z | 2022-01-23T12:11:27Z | 27 | 22 | 17 | 17 | 0 | 107 | 163 (0.18%) | 14 | Time-based weak label |
| wardbeck | wpscan | 2022-01-23T12:11:27Z | 2022-01-23T12:11:49Z | 22 | 750 | 0 | 0 | 0 | 759 | 1,509 (1.65%) | 12 | Time-based weak label |
| wardbeck | dirb | 2022-01-23T12:11:49Z | 2022-01-23T12:12:17Z | 28 | 4,459 | 0 | 0 | 0 | 63 | 4,522 (4.96%) | 8 | Time-based weak label |
| wardbeck | webshell | 2022-01-23T12:12:17Z | 2022-01-23T12:13:45Z | 88 | 9 | 2 | 2 | 0 | 2 | 15 (0.02%) | 7 | Time-based weak label |
| wardbeck | cracking | 2022-01-23T12:13:45Z | 2022-01-23T12:54:17Z | 2432 | 384 | 184 | 184 | 0 | 4 | 756 (0.83%) | 13 | Time-based weak label |
| wardbeck | reverse_shell | 2022-01-23T12:54:17Z | 2022-01-23T12:55:00Z | 43 | 6 | 0 | 0 | 0 | 0 | 6 (0.01%) | 1 | Time-based weak label |
| wardbeck | privilege_escalation | 2022-01-23T12:55:00Z | 2022-01-23T12:55:31Z | 31 | 13 | 0 | 0 | 0 | 28 | 41 (0.04%) | 15 | Time-based weak label |
| wardbeck | outside | — | — | — | 33,529 | 24,303 | 24,303 | 0 | 2,082 | 84,217 (92.29%) | 75 | Outside attack window |
| wardbeck | unlabeled | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Unlabeled |
| wardbeck | ambiguous | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Ambiguous |
| wheeler | service_stop | 2022-01-29T05:27:24Z | 2022-01-29T05:27:26Z | 2 | 0 | 0 | 0 | 0 | 2 | 2 (0.00%) | 2 | Time-based weak label |
| wheeler | dnsteal | 2022-01-29T05:27:26Z | 2022-01-29T06:27:26Z | 3600 | 175 | 143 | 143 | 0 | 5 | 466 (0.08%) | 11 | Time-based weak label |
| wheeler | network_scans | 2022-01-30T07:35:13Z | 2022-01-30T07:39:03Z | 230 | 15 | 314 | 314 | 0 | 0 | 643 (0.10%) | 7 | Time-based weak label |
| wheeler | service_scans | 2022-01-30T07:39:03Z | 2022-01-30T07:39:29Z | 26 | 69 | 36 | 36 | 0 | 129 | 270 (0.04%) | 18 | Time-based weak label |
| wheeler | dirb | 2022-01-30T07:39:29Z | 2022-01-30T07:56:04Z | 995 | 412,693 | 156 | 160 | 0 | 4,533 | 417,542 (67.77%) | 21 | Time-based weak label |
| wheeler | wpscan | 2022-01-30T07:56:04Z | 2022-01-30T07:56:46Z | 42 | 6,638 | 16 | 16 | 0 | 6,653 | 13,323 (2.16%) | 16 | Time-based weak label |
| wheeler | webshell | 2022-01-30T07:56:46Z | 2022-01-30T07:57:08Z | 22 | 0 | 4 | 4 | 0 | 2 | 10 (0.00%) | 5 | Time-based weak label |
| wheeler | reverse_shell | 2022-01-30T17:51:12Z | 2022-01-30T17:51:52Z | 40 | 0 | 12 | 12 | 0 | 1 | 25 (0.00%) | 7 | Time-based weak label |
| wheeler | privilege_escalation | 2022-01-30T17:51:52Z | 2022-01-30T17:52:20Z | 28 | 9 | 8 | 8 | 0 | 28 | 53 (0.01%) | 18 | Time-based weak label |
| wheeler | outside | — | — | — | 47,037 | 67,940 | 67,981 | 0 | 869 | 183,827 (29.83%) | 66 | Outside attack window |
| wheeler | unlabeled | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Unlabeled |
| wheeler | ambiguous | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Ambiguous |
| wilson | service_stop | 2022-02-06T10:47:15Z | 2022-02-06T10:47:17Z | 2 | 0 | 0 | 0 | 0 | 2 | 2 (0.00%) | 2 | Time-based weak label |
| wilson | dnsteal | 2022-02-06T10:47:17Z | 2022-02-06T11:47:17Z | 3600 | 1,101 | 880 | 880 | 0 | 5 | 2,866 (0.45%) | 11 | Time-based weak label |
| wilson | network_scans | 2022-02-07T10:57:17Z | 2022-02-07T10:59:13Z | 116 | 6 | 92 | 92 | 0 | 0 | 190 (0.03%) | 5 | Time-based weak label |
| wilson | service_scans | 2022-02-07T10:59:13Z | 2022-02-07T10:59:44Z | 31 | 75 | 48 | 48 | 0 | 158 | 329 (0.05%) | 20 | Time-based weak label |
| wilson | dirb | 2022-02-07T10:59:44Z | 2022-02-07T11:19:53Z | 1209 | 423,894 | 228 | 228 | 0 | 4,535 | 428,885 (67.62%) | 20 | Time-based weak label |
| wilson | wpscan | 2022-02-07T11:19:53Z | 2022-02-07T11:20:27Z | 34 | 3,199 | 24 | 24 | 0 | 3,212 | 6,459 (1.02%) | 16 | Time-based weak label |
| wilson | webshell | 2022-02-07T11:20:27Z | 2022-02-07T11:20:39Z | 12 | 0 | 20 | 20 | 0 | 1 | 41 (0.01%) | 5 | Time-based weak label |
| wilson | cracking | 2022-02-07T11:20:39Z | 2022-02-07T11:47:40Z | 1621 | 486 | 399 | 399 | 0 | 3 | 1,287 (0.20%) | 11 | Time-based weak label |
| wilson | reverse_shell | 2022-02-07T11:47:40Z | 2022-02-07T11:48:18Z | 38 | 9 | 4 | 4 | 0 | 1 | 18 (0.00%) | 6 | Time-based weak label |
| wilson | privilege_escalation | 2022-02-07T11:48:18Z | 2022-02-07T11:48:53Z | 35 | 22 | 0 | 0 | 0 | 9 | 31 (0.00%) | 12 | Time-based weak label |
| wilson | outside | — | — | — | 66,435 | 63,343 | 63,343 | 0 | 1,017 | 194,138 (30.61%) | 83 | Outside attack window |
| wilson | unlabeled | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Unlabeled |
| wilson | ambiguous | — | — | — | 0 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 | Ambiguous |

### Phân bố annotation event upstream

| Annotation | Tổng | Wazuh native | Suricata EVE | Suricata fast | Suricata other | AMiner |
| --- | --- | --- | --- | --- | --- | --- |
| dirb | 1,688,945 | 1,670,616 | 0 | 0 | 0 | 18,329 |
| - | 838,571 | 288,881 | 233,523 | 306,723 | 0 | 9,444 |
| dnsteal | 72,934 | 0 | 72,890 | 0 | 0 | 44 |
| wpscan | 54,779 | 27,288 | 0 | 0 | 0 | 27,491 |
| service_scan | 258 | 42 | 216 | 0 | 0 | 0 |
| escalated_sudo_command | 183 | 56 | 0 | 0 | 0 | 127 |
| attacker_change_user | 100 | 22 | 0 | 0 | 0 | 78 |
| webshell_cmd | 25 | 0 | 0 | 0 | 0 | 25 |
| crack_passwords | 11 | 0 | 0 | 0 | 0 | 11 |
| dns_scan | 9 | 0 | 0 | 0 | 0 | 9 |
| online_cracking | 6 | 0 | 6 | 0 | 0 | 0 |

Bảng trên mô tả cột archive theo căn hàng cùng scenario. Các dòng dương có thể được khai thác sau khi xác nhận mapping, key collision và scope từng label. Cần dùng raw annotation và chất lượng riêng, tránh trộn thành một taxonomy với phase. Độ lệch mục tiêu đo trên archive là 72,212 dòng annotated dương có time label nền theo upstream. Đây là lý do giữ bucket outside chưa gán benign.

## 6. Data Quality

**VERIFIED.** Public đọc 2,655,821 dòng, 2,655,821 JSON objects, 0 lỗi JSON và 0 dòng non-object. Trong local, đọc 127,612 dòng alert/EVE, 0 lỗi JSON. Các `full_log` dạng object-JSON có leading `{` có 0 lỗi parse public, 0 lỗi local. Theo thứ tự vật lý trong mỗi source/file có 0 bước clock lùi public, 9 local. Lịch sử cần event ordering/arrival policy. Schema ở mục 8 có null/rỗng/mixed type và cardinality theo từng path, gồm 180 path Wazuh/Suricata, 61 AMiner, 125 local raw alerts.

Không gặp invalid type trên allowlist kiểm kiểu FIELDS.

| Field port | Giá trị đã kiểm AIT + local | Sai miền/không parse được |
| --- | --- | --- |
| srcport | 3,315 | 0 |
| dstport | 0 | 0 |
| src_port | 306,777 | 0 |
| dest_port | 306,777 | 0 |

- Null tường minh, trường vắng và chuỗi/container rỗng được đếm riêng. `data.srcport` kiểu chuỗi được chấp nhận ở dialect Wazuh khi schema cho phép. Đồng nhất kiểu số nguyên và kiểm miền 0–65535 là yêu cầu của adapter tương lai. `rule.level` là mức rule Wazuh, `data.alert.severity` là mức ưu tiên signature Suricata. Hai thang đo cần giữ riêng.
- Mẫu đã thay giá trị định danh và nội dung, chỉ minh họa cấu trúc quan sát. Native AIT `{"@timestamp":"2022-01-15T02:32:32Z","rule":{"id":"52507","level":3},"decoder":{"name":"freshclam"},"predecoder":{"timestamp":"Jan 15 02:32:32"}}`. Suricata EVE `{"data":{"event_type":"alert","src_ip":"192.0.2.10","dest_port":"443","proto":"TCP","alert":{"signature_id":"1234","severity":"3"}}}`. Suricata fast `{"location":"/var/log/suricata/fast.log","decoder":{"name":"snort"},"data":{"srcip":"192.0.2.10","dstip":"192.0.2.20","id":"1234"}}`. AMiner `{"AnalysisComponent":{"AnalysisComponentName":"<component>"},"LogData":{"DetectionTimestamp":[1642204801.16],"RawLogData":["<redacted>"]},"AMiner":{"ID":"<redacted>"}}`. Local `{"timestamp":"2026-11-19T07:46:15.098+0000","rule":{"level":12,"id":"100001"},"location":"/var/log/suricata/eve.json","data":{"event_type":"alert","dest_port":"80"}}`.

## 7. Duplicate Analysis

| Fingerprint | N | Unique | Nhóm lặp | Dòng dư | Nhóm qua scenario | Dòng qua scenario | Nhóm >1 phase dương | Dòng trong nhóm conflict | Nhóm dương + outside |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| canonical | 2,655,821 | 2,652,572 | 2,160 | 3,249 | 0 | 0 | 0 | 0 | 0 |
| exact | 2,655,821 | 2,655,236 | 200 | 585 | 0 | 0 | 0 | 0 | 0 |
| features | 2,600,263 | 13,655 | 13,615 | 2,586,608 | 10,722 | 2,590,616 | 29 | 2,467,190 | 931 |

| Scope | EVE envelope có khóa | Fast/raw có khóa | Shared keys | EVE matches | Fast/raw matches | Pair min | Shared key nonunique |
| --- | --- | --- | --- | --- | --- | --- | --- |
| fox | 11,084 | 11,084 | 11,071 | 11,084 | 11,084 | 11,084 | 6 |
| harrison | 67,384 | 67,411 | 67,294 | 67,384 | 67,384 | 67,384 | 42 |
| russellmitchell | 9,186 | 9,186 | 9,166 | 9,186 | 9,186 | 9,186 | 6 |
| santos | 44,112 | 44,112 | 44,090 | 44,112 | 44,112 | 44,112 | 15 |
| shaw | 16,692 | 16,708 | 16,636 | 16,692 | 16,692 | 16,692 | 24 |
| wardbeck | 24,510 | 24,510 | 24,469 | 24,510 | 24,510 | 24,510 | 23 |
| wheeler | 68,629 | 68,674 | 68,572 | 68,629 | 68,629 | 68,629 | 18 |
| wilson | 65,038 | 65,038 | 64,890 | 65,038 | 65,038 | 65,038 | 51 |
| AIT tổng | 306,635 | 306,723 | 306,188 | 306,635 | 306,635 | 306,635 | 185 |
| Local tổng | 146 | 145 | 145 | 145 | 145 | 145 | 0 |

AIT có 0 EVE alert nhúng parse được trong `full_log` và 0 hàng khớp các trường timestamp, tuple, protocol và SID với `data`. Toàn bộ cohort EVE AIT dùng object `data` từ export. Local có `full_log` EVE parse được ở 143 dòng và 143 dòng khớp các field cốt lõi với `data`. Cặp EVE/fast còn lại chưa xác nhận qua khóa trên, cần phân biệt khác biểu diễn với bỏ mất record.

| Scenario | Source | Phút active | Peak / phút | Phút ≥100 |
| --- | --- | --- | --- | --- |
| fox | AMiner | 437 | 4,428 | 21 |
| fox | Suricata EVE | 494 | 312 | 17 |
| fox | Suricata fast | 494 | 312 | 17 |
| fox | Wazuh native | 3,200 | 21,872 | 21 |
| harrison | AMiner | 334 | 4,116 | 28 |
| harrison | Suricata EVE | 6,527 | 517 | 36 |
| harrison | Suricata fast | 6,527 | 517 | 36 |
| harrison | Wazuh native | 3,268 | 16,525 | 28 |
| russellmitchell | AMiner | 172 | 2,983 | 2 |
| russellmitchell | Suricata EVE | 704 | 260 | 15 |
| russellmitchell | Suricata fast | 704 | 260 | 15 |
| russellmitchell | Wazuh native | 1,995 | 4,728 | 2 |
| santos | AMiner | 280 | 3,356 | 1 |
| santos | Suricata EVE | 3,873 | 282 | 18 |
| santos | Suricata fast | 3,873 | 282 | 18 |
| santos | Wazuh native | 2,846 | 7,729 | 1 |
| shaw | AMiner | 310 | 559 | 2 |
| shaw | Suricata EVE | 640 | 280 | 34 |
| shaw | Suricata fast | 640 | 280 | 34 |
| shaw | Wazuh native | 3,565 | 4,648 | 2 |
| wardbeck | AMiner | 431 | 913 | 1 |
| wardbeck | Suricata EVE | 1,061 | 300 | 49 |
| wardbeck | Suricata fast | 1,061 | 300 | 49 |
| wardbeck | Wazuh native | 3,343 | 4,384 | 2 |
| wheeler | AMiner | 309 | 6,655 | 18 |
| wheeler | Suricata EVE | 3,797 | 338 | 56 |
| wheeler | Suricata fast | 3,797 | 338 | 56 |
| wheeler | Wazuh native | 4,089 | 26,955 | 18 |
| wilson | AMiner | 379 | 3,198 | 22 |
| wilson | Suricata EVE | 4,009 | 406 | 45 |
| wilson | Suricata fast | 4,009 | 406 | 45 |
| wilson | Wazuh native | 4,683 | 22,254 | 22 |

- BLAKE2b-128 trên mỗi dòng JSON sau khi bỏ CR/LF cho exact. Canonical bỏ envelope, dùng sensor, observer và object EVE trong `data` đã chuẩn hóa, hoặc location, clock và `full_log` cho Wazuh/fast. AMiner dùng observer, detection time và mảng raw logs. `features` dùng source, decoder, event subtype, protocol, đích port, app protocol và HTTP method/status. Bỏ AMiner. Fingerprint trường thiếu giữ giá trị thiếu. Giống nhau qua projection có thể là hai sự kiện hợp lệ với cùng quan sát. Các khóa canonical là heuristic và có thể gộp dòng hợp lệ cùng giây hoặc bỏ sót bản sao ở các location/observer khác nhau.
- Cặp EVE ↔ fast và raw EVE ↔ Wazuh đo bằng microsecond timestamp, signature ID, địa chỉ nguồn và đích, trong cùng scenario/run. Fast dùng thành phần SID ở giữa chuỗi `GID:SID:REV` và chuẩn hóa địa chỉ từ giá trị `data.srcip` / `data.dstip` có thể chứa port. `min(left,right)` theo khóa cho số ghép bảo thủ, có thể trùng khóa khi thiếu sensor ID/port. Một EVE trong envelope và cùng EVE trong `full_log` là hai biểu diễn nằm trong một hàng. Ưu tiên bản ghi EVE có cấu trúc khi đã xác nhận cùng sự kiện. Kiểm sensor, ports và flow/transaction nếu cả hai nguồn cấp được. Giữ bản gốc làm bằng chứng.
- Template proxy dùng `source + signature_id/rule_id/component`. Alert burst đếm cửa sổ phút UTC cố định theo source/scenario. `≥100` là ngưỡng mô tả, không dùng tạo nhãn. Nhiều dòng cùng template có thể phản ánh alert hợp lệ. Dùng giới hạn train-only theo episode × source × type × cửa sổ ngắn, hoặc trọng số nghịch căn tần suất đã cap. Tái tính theo từng fold để tránh leakage.

## 8. Full Feature Schema

Mỗi dòng là JSON path thực. `[]` duyệt từng phần tử. `Có` đếm số record hiện diện, gồm giá trị null. Với path mảng, kiểu/null/rỗng đếm số phần tử, nên tổng có thể lớn hơn số record. `Thiếu % = (N − hiện diện)/N`. Cardinality scalar đếm hash phân biệt đến 2.048, sau đó dùng linear counting bitmap 262.144 ô `~`. Saturation báo cận dưới. Container được đếm theo hash cấu trúc chuẩn hóa thứ tự key object và giữ thứ tự mảng. Với field có cả scalar lẫn container, báo hai giá trị riêng. Các ví dụ thay mọi giá trị bằng đại diện đúng kiểu. `KEEP` là ứng viên trong feature set được chỉ định, `CONTEXT_ONLY` dùng định tuyến, ghép hoặc hiển thị và chỉ tham gia feature được duyệt, `DROP` loại khỏi X, `UNVERIFIED` cần parity test hoặc semantic review.

### AIT Wazuh và Suricata

| Path | Type và số giá trị | Có | Thiếu % | Null | Rỗng | Sai kiểu | Cardinality | Ví dụ | Ý nghĩa | Online | Leakage | Quyết định |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `@timestamp` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | ~295003 | `"<redacted>"` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `GeoLocation` | dict 64,375 | 64,375 (2.48%) | 97.52% | 0 | 0 | 0 | 155 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `GeoLocation.city_name` | str 32,316 | 32,316 (1.24%) | 98.76% | 0 | 0 | 0 | 91 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `GeoLocation.country_name` | str 63,279 | 63,279 (2.43%) | 97.57% | 0 | 0 | 0 | 35 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `GeoLocation.location` | dict 64,375 | 64,375 (2.48%) | 97.52% | 0 | 0 | 0 | 154 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `GeoLocation.location.lat` | float 63,063, int 1,312 | 64,375 (2.48%) | 97.52% | 0 | 0 | 0 | 154 | `1.25` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `GeoLocation.location.lon` | float 63,063, int 1,312 | 64,375 (2.48%) | 97.52% | 0 | 0 | 0 | 154 | `1.25` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `GeoLocation.region_name` | str 32,473 | 32,473 (1.25%) | 98.75% | 0 | 0 | 0 | 66 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `_source` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |
| `agent` | dict 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 82 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `agent.id` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 33 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `agent.ip` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 77 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `agent.name` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `data` | dict 2,314,575 | 2,314,575 (89.01%) | 10.99% | 0 | 0 | 0 | ~2156961 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `data.alert` | dict 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 29 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.alert.action` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.category` | str 306,632 | 306,632 (11.79%) | 88.21% | 0 | 0 | 0 | 6 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.gid` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata` | dict 96,088 | 96,088 (3.70%) | 96.30% | 0 | 0 | 0 | 14 | `{…}` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.affected_product` | list 92,591 | 92,591 (3.56%) | 96.44% | 0 | 0 | 0 | 2 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.affected_product[]` | str 92,591 | 92,591 (3.56%) | 96.44% | 0 | 0 | 0 | 2 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.attack_target` | list 92,603 | 92,603 (3.56%) | 96.44% | 0 | 0 | 0 | 2 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.attack_target[]` | str 92,603 | 92,603 (3.56%) | 96.44% | 0 | 0 | 0 | 2 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.created_at` | list 96,088 | 96,088 (3.70%) | 96.30% | 0 | 0 | 0 | 12 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.created_at[]` | str 96,088 | 96,088 (3.70%) | 96.30% | 0 | 0 | 0 | 12 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.deployment` | list 92,603 | 92,603 (3.56%) | 96.44% | 0 | 0 | 0 | 1 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.deployment[]` | str 92,603 | 92,603 (3.56%) | 96.44% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.former_category` | list 95,971 | 95,971 (3.69%) | 96.31% | 0 | 0 | 0 | 5 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.former_category[]` | str 95,971 | 95,971 (3.69%) | 96.31% | 0 | 0 | 0 | 5 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.performance_impact` | list 138 | 138 (0.01%) | 99.99% | 0 | 0 | 0 | 1 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.performance_impact[]` | str 138 | 138 (0.01%) | 99.99% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.signature_severity` | list 92,603 | 92,603 (3.56%) | 96.44% | 0 | 0 | 0 | 3 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | KEEP |
| `data.alert.metadata.signature_severity[]` | str 92,603 | 92,603 (3.56%) | 96.44% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.updated_at` | list 96,088 | 96,088 (3.70%) | 96.30% | 0 | 0 | 0 | 13 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.updated_at[]` | str 96,088 | 96,088 (3.70%) | 96.30% | 0 | 0 | 0 | 13 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.rev` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 7 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.severity` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | KEEP |
| `data.alert.signature` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 29 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.signature_id` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 29 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | KEEP |
| `data.app_proto` | str 306,576 | 306,576 (11.79%) | 88.21% | 0 | 0 | 0 | 5 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.app_proto_tc` | str 9 | 9 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.audit` | dict 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 112 | `{…}` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.auid` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.command` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.audit.euid` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.exe` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.gid` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.id` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 91 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.pid` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 28 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.session` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.type` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.audit.uid` | str 112 | 112 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.command` | str 35 | 35 (0.00%) | 100.00% | 0 | 0 | 0 | 7 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.dest_ip` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | ~4155 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.dest_port` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | ~13523 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.dns` | dict 92,415 | 92,415 (3.55%) | 96.45% | 0 | 0 | 0 | ~92471 | `{…}` | Thông tin DNS theo producer | Theo subtype, chỉ trích thuộc tính allowlist | Tên miền có thể định danh | UNVERIFIED |
| `data.dns.query` | list 92,415 | 92,415 (3.55%) | 96.45% | 0 | 0 | 0 | ~92145 | `[…]` | Thông tin DNS theo producer | Theo subtype, chỉ trích thuộc tính allowlist | Tên miền có thể định danh | UNVERIFIED |
| `data.dns.query[]` | dict 92,415 | 92,415 (3.55%) | 96.45% | 0 | 0 | 0 | ~92176 | `{…}` | Thông tin DNS theo producer | Theo subtype, chỉ trích thuộc tính allowlist | Tên miền có thể định danh | UNVERIFIED |
| `data.dns.query[].id` | int 92,415 | 92,415 (3.55%) | 96.45% | 0 | 0 | 0 | ~54745 | `7` | Thông tin DNS theo producer | Theo subtype, chỉ trích thuộc tính allowlist | Tên miền có thể định danh | UNVERIFIED |
| `data.dns.query[].rrname` | str 92,415 | 92,415 (3.55%) | 96.45% | 0 | 0 | 0 | ~36654 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.dns.query[].rrtype` | str 92,415 | 92,415 (3.55%) | 96.45% | 0 | 0 | 0 | 3 | `"<redacted>"` | Thông tin DNS theo producer | Theo subtype, chỉ trích thuộc tính allowlist | Tên miền có thể định danh | UNVERIFIED |
| `data.dns.query[].tx_id` | int 92,415 | 92,415 (3.55%) | 96.45% | 0 | 0 | 0 | 36 | `7` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.dns.query[].type` | str 92,415 | 92,415 (3.55%) | 96.45% | 0 | 0 | 0 | 1 | `"<redacted>"` | Thông tin DNS theo producer | Theo subtype, chỉ trích thuộc tính allowlist | Tên miền có thể định danh | UNVERIFIED |
| `data.dstip` | str 307,857 | 307,857 (11.84%) | 88.16% | 0 | 0 | 0 | ~50115 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.dstport` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |
| `data.dstuser` | str 1,045 | 1,045 (0.04%) | 99.96% | 0 | 0 | 0 | 110 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.euid` | str 727 | 727 (0.03%) | 99.97% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.event_type` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 1 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.files` | list 114 | 114 (0.00%) | 100.00% | 0 | 0 | 0 | 29 | `[…]` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.files[]` | dict 114 | 114 (0.00%) | 100.00% | 0 | 0 | 0 | 29 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.files[].filename` | str 114 | 114 (0.00%) | 100.00% | 0 | 0 | 0 | 10 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.files[].gaps` | bool 114 | 114 (0.00%) | 100.00% | 0 | 0 | 0 | 2 | `true` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.files[].sid` | list 114 | 114 (0.00%) | 100.00% | 0 | 114 | 0 | 1 | `[…]` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.files[].size` | int 114 | 114 (0.00%) | 100.00% | 0 | 0 | 0 | 29 | `7` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.files[].state` | str 114 | 114 (0.00%) | 100.00% | 0 | 0 | 0 | 2 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.files[].stored` | bool 114 | 114 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `true` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.files[].tx_id` | int 114 | 114 (0.00%) | 100.00% | 0 | 0 | 0 | 2 | `7` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.flow` | dict 306,578 | 306,578 (11.79%) | 88.21% | 0 | 0 | 0 | ~200849 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.flow.bytes_toclient` | str 306,578 | 306,578 (11.79%) | 88.21% | 0 | 0 | 0 | 1878 | `"<redacted>"` | Metadata/counter flow tại thời điểm EVE emit | Không coi là flow đã hoàn tất | Timing, khác capture | UNVERIFIED |
| `data.flow.bytes_toserver` | str 306,578 | 306,578 (11.79%) | 88.21% | 0 | 0 | 0 | ~3818 | `"<redacted>"` | Metadata/counter flow tại thời điểm EVE emit | Không coi là flow đã hoàn tất | Timing, khác capture | UNVERIFIED |
| `data.flow.pkts_toclient` | str 306,578 | 306,578 (11.79%) | 88.21% | 0 | 0 | 0 | 141 | `"<redacted>"` | Metadata/counter flow tại thời điểm EVE emit | Không coi là flow đã hoàn tất | Timing, khác capture | UNVERIFIED |
| `data.flow.pkts_toserver` | str 306,578 | 306,578 (11.79%) | 88.21% | 0 | 0 | 0 | 263 | `"<redacted>"` | Metadata/counter flow tại thời điểm EVE emit | Không coi là flow đã hoàn tất | Timing, khác capture | UNVERIFIED |
| `data.flow.start` | str 306,578 | 306,578 (11.79%) | 88.21% | 0 | 0 | 0 | ~133634 | `"<redacted>"` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `data.flow_id` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | ~133185 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.http` | dict 3,978 | 3,978 (0.15%) | 99.85% | 0 | 0 | 0 | 597 | `{…}` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.hostname` | str 3,599 | 3,599 (0.14%) | 99.86% | 0 | 0 | 0 | 35 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.http.http_content_type` | str 206 | 206 (0.01%) | 99.99% | 0 | 0 | 0 | 3 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.http_method` | str 3,599 | 3,599 (0.14%) | 99.86% | 0 | 0 | 0 | 2 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.http.http_port` | str 379 | 379 (0.01%) | 99.99% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.http_refer` | str 20 | 20 (0.00%) | 100.00% | 0 | 0 | 0 | 2 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.http_user_agent` | str 3,597 | 3,597 (0.14%) | 99.86% | 0 | 0 | 0 | 5 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.http.length` | str 3,978 | 3,978 (0.15%) | 99.85% | 0 | 0 | 0 | 277 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.protocol` | str 3,599 | 3,599 (0.14%) | 99.86% | 0 | 0 | 0 | 1 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.http.redirect` | str 12 | 12 (0.00%) | 100.00% | 0 | 0 | 0 | 12 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.status` | str 1,231 | 1,231 (0.05%) | 99.95% | 0 | 0 | 0 | 7 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.http.url` | str 3,978 | 3,978 (0.15%) | 99.85% | 0 | 0 | 0 | 226 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.id` | str 2,005,605 | 2,005,605 (77.13%) | 22.87% | 0 | 0 | 0 | 38 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.in_iface` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 2 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.metadata` | dict 210,512 | 210,512 (8.10%) | 91.90% | 0 | 0 | 0 | 22 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.metadata.flowints` | dict 210,512 | 210,512 (8.10%) | 91.90% | 0 | 0 | 0 | 22 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.metadata.flowints.http` | dict 440 | 440 (0.02%) | 99.98% | 0 | 0 | 0 | 17 | `{…}` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.metadata.flowints.http.anomaly` | dict 440 | 440 (0.02%) | 99.98% | 0 | 0 | 0 | 17 | `{…}` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.metadata.flowints.http.anomaly.count` | str 440 | 440 (0.02%) | 99.98% | 0 | 0 | 0 | 17 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.metadata.flowints.smtp` | dict 18 | 18 (0.00%) | 100.00% | 0 | 0 | 0 | 2 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.metadata.flowints.smtp.anomaly` | dict 18 | 18 (0.00%) | 100.00% | 0 | 0 | 0 | 2 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.metadata.flowints.smtp.anomaly.count` | str 18 | 18 (0.00%) | 100.00% | 0 | 0 | 0 | 2 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.metadata.flowints.tls` | dict 210,054 | 210,054 (8.08%) | 91.92% | 0 | 0 | 0 | 3 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.metadata.flowints.tls.anomaly` | dict 210,054 | 210,054 (8.08%) | 91.92% | 0 | 0 | 0 | 3 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.metadata.flowints.tls.anomaly.count` | str 210,054 | 210,054 (8.08%) | 91.92% | 0 | 0 | 0 | 3 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.proto` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | 2 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.protocol` | str 1,696,191 | 1,696,191 (65.23%) | 34.77% | 0 | 0 | 0 | 5 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.pwd` | str 35 | 35 (0.00%) | 100.00% | 0 | 0 | 0 | 14 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.src_ip` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | ~4178 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.src_port` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | ~42786 | `"<redacted>"` | Source port theo decoder/EVE | Context cho canonical event | Fingerprint | CONTEXT_ONLY |
| `data.srcip` | str 2,007,556 | 2,007,556 (77.21%) | 22.79% | 0 | 0 | 0 | ~4217 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.srcport` | str 2,781 | 2,781 (0.11%) | 99.89% | 0 | 0 | 0 | 629 | `"<redacted>"` | Source port theo decoder/EVE | Context cho canonical event | Fingerprint | CONTEXT_ONLY |
| `data.srcuser` | str 1,915 | 1,915 (0.07%) | 99.93% | 0 | 0 | 0 | 188 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.timestamp` | str 306,635 | 306,635 (11.79%) | 88.21% | 0 | 0 | 0 | ~200956 | `"<redacted>"` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `data.tls` | dict 210,189 | 210,189 (8.08%) | 91.92% | 0 | 0 | 0 | ~3590 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.fingerprint` | str 65 | 65 (0.00%) | 100.00% | 0 | 0 | 0 | 6 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.issuerdn` | str 65 | 65 (0.00%) | 100.00% | 0 | 0 | 0 | 2 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3` | dict 210,153 | 210,153 (8.08%) | 91.92% | 0 | 0 | 0 | 10 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3.hash` | str 210,153 | 210,153 (8.08%) | 91.92% | 0 | 0 | 0 | 10 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3.string` | str 210,153 | 210,153 (8.08%) | 91.92% | 0 | 0 | 0 | 10 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3s` | dict 95 | 95 (0.00%) | 100.00% | 0 | 0 | 0 | 6 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3s.hash` | str 95 | 95 (0.00%) | 100.00% | 0 | 0 | 0 | 6 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3s.string` | str 95 | 95 (0.00%) | 100.00% | 0 | 0 | 0 | 6 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.notafter` | str 65 | 65 (0.00%) | 100.00% | 0 | 0 | 0 | 6 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.notbefore` | str 65 | 65 (0.00%) | 100.00% | 0 | 0 | 0 | 6 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.serial` | str 65 | 65 (0.00%) | 100.00% | 0 | 0 | 0 | 6 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.session_resumed` | str 24 | 24 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.sni` | str 210,135 | 210,135 (8.08%) | 91.92% | 0 | 0 | 0 | ~2362 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.subject` | str 65 | 65 (0.00%) | 100.00% | 0 | 0 | 0 | 6 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.version` | str 210,189 | 210,189 (8.08%) | 91.92% | 0 | 0 | 0 | 3 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tty` | str 762 | 762 (0.03%) | 99.97% | 0 | 0 | 0 | 4 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tx_id` | str 306,605 | 306,605 (11.79%) | 88.21% | 0 | 0 | 0 | 100 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.uid` | str 858 | 858 (0.03%) | 99.97% | 0 | 0 | 0 | 2 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.url` | str 1,696,191 | 1,696,191 (65.23%) | 34.77% | 0 | 0 | 0 | ~433094 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `decoder` | dict 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 426 | 0 | 14 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `decoder.ftscomment` | str 35 | 35 (0.00%) | 100.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Decoder hoặc kênh nhập log | Định tuyến. Decoder family cần parity | Fingerprint ruleset | CONTEXT_ONLY |
| `decoder.name` | str 2,599,837 | 2,599,837 (99.98%) | 0.02% | 0 | 0 | 0 | 11 | `"<redacted>"` | Decoder hoặc kênh nhập log | Định tuyến. Decoder family cần parity | Fingerprint ruleset | CONTEXT_ONLY |
| `decoder.parent` | str 587,933 | 587,933 (22.61%) | 77.39% | 0 | 0 | 0 | 8 | `"<redacted>"` | Decoder hoặc kênh nhập log | Định tuyến. Decoder family cần parity | Fingerprint ruleset | CONTEXT_ONLY |
| `full_log` | str 2,293,628 | 2,293,628 (88.21%) | 11.79% | 0 | 0 | 0 | ~2112306 | `"<redacted>"` | Vị trí hoặc nội dung log gốc | Parser/lineage nội bộ | Marker, path, bí mật | DROP |
| `id` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | ~2578866 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `input` | dict 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `input.type` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Decoder hoặc kênh nhập log | Định tuyến. Decoder family cần parity | Fingerprint ruleset | CONTEXT_ONLY |
| `location` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 15 | `"<redacted>"` | Vị trí hoặc nội dung log gốc | Parser/lineage nội bộ | Marker, path, bí mật | DROP |
| `manager` | dict 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `manager.name` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `predecoder` | dict 594,634 | 594,634 (22.87%) | 77.13% | 0 | 0 | 0 | ~290446 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `predecoder.hostname` | str 287,911 | 287,911 (11.07%) | 88.93% | 0 | 0 | 0 | 28 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `predecoder.program_name` | str 287,911 | 287,911 (11.07%) | 88.93% | 0 | 0 | 0 | 8 | `"<redacted>"` | Metadata trích từ log gốc | Parser theo nguồn | Dấu vết môi trường | CONTEXT_ONLY |
| `predecoder.timestamp` | str 594,634 | 594,634 (22.87%) | 77.13% | 0 | 0 | 0 | ~287070 | `"<redacted>"` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `previous_output` | str 123,544 | 123,544 (4.75%) | 95.25% | 0 | 0 | 0 | ~122180 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `rule` | dict 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | ~437742 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `rule.description` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 59 | `"<redacted>"` | Mô tả rule | Hiển thị | Rất cao | CONTEXT_ONLY |
| `rule.firedtimes` | int 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | ~325755 | `7` | Bộ đếm rule Wazuh chịu reset/lifecycle | Hiển thị | Cao | CONTEXT_ONLY |
| `rule.frequency` | int 132,942 | 132,942 (5.11%) | 94.89% | 0 | 0 | 0 | 4 | `7` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.gdpr` | list 1,997,890 | 1,997,890 (76.83%) | 23.17% | 0 | 0 | 0 | 4 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.gdpr[]` | str 2,000,708 | 1,997,890 (76.83%) | 23.17% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.gpg13` | list 287,898 | 287,898 (11.07%) | 88.93% | 0 | 0 | 0 | 8 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.gpg13[]` | str 565,080 | 287,898 (11.07%) | 88.93% | 0 | 0 | 0 | 8 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.groups` | list 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 22 | `[…]` | Nhóm rule Wazuh | Rule-aware | Cao | KEEP |
| `rule.groups[]` | str 6,725,997 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 28 | `"<redacted>"` | Nhóm rule Wazuh | Rule-aware | Cao | KEEP |
| `rule.hipaa` | list 292,059 | 292,059 (11.23%) | 88.77% | 0 | 0 | 0 | 1 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.hipaa[]` | str 292,059 | 292,059 (11.23%) | 88.77% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.id` | str 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 31 | `"<redacted>"` | Mã rule Wazuh | Rule-aware | Cao | KEEP |
| `rule.level` | int 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 7 | `7` | Mức rule Wazuh | Rule-aware | Cao | KEEP |
| `rule.mail` | bool 2,600,263 | 2,600,263 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `true` | Cờ gửi mail của rule | Metadata | Ruleset | DROP |
| `rule.mitre` | dict 403,026 | 403,026 (15.50%) | 84.50% | 0 | 0 | 0 | 10 | `{…}` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.id` | list 403,026 | 403,026 (15.50%) | 84.50% | 0 | 0 | 0 | 10 | `[…]` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.id[]` | str 404,532 | 403,026 (15.50%) | 84.50% | 0 | 0 | 0 | 10 | `"<redacted>"` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.tactic` | list 403,026 | 403,026 (15.50%) | 84.50% | 0 | 0 | 0 | 9 | `[…]` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.tactic[]` | str 1,238,293 | 403,026 (15.50%) | 84.50% | 0 | 0 | 0 | 8 | `"<redacted>"` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.technique` | list 403,026 | 403,026 (15.50%) | 84.50% | 0 | 0 | 0 | 10 | `[…]` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.technique[]` | str 404,532 | 403,026 (15.50%) | 84.50% | 0 | 0 | 0 | 10 | `"<redacted>"` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.nist_800_53` | list 1,996,223 | 1,996,223 (76.77%) | 23.23% | 0 | 0 | 0 | 10 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.nist_800_53[]` | str 3,987,498 | 1,996,223 (76.77%) | 23.23% | 0 | 0 | 0 | 7 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.pci_dss` | list 1,997,890 | 1,997,890 (76.83%) | 23.17% | 0 | 0 | 0 | 12 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.pci_dss[]` | str 3,712,122 | 1,997,890 (76.83%) | 23.17% | 0 | 0 | 0 | 10 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.tsc` | list 1,996,223 | 1,996,223 (76.77%) | 23.23% | 0 | 0 | 0 | 7 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.tsc[]` | str 12,776,041 | 1,996,223 (76.77%) | 23.23% | 0 | 0 | 0 | 8 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `timestamp` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |

### AIT AMiner

| Path | Type và số giá trị | Có | Thiếu % | Null | Rỗng | Sai kiểu | Cardinality | Ví dụ | Ý nghĩa | Online | Leakage | Quyết định |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `AMiner` | dict 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 86 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `AMiner.ID` | str 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 86 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `AnalysisComponent` | dict 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | ~6582 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `AnalysisComponent.AffectedIdValues` | list 1,043 | 1,043 (1.88%) | 98.12% | 0 | 1,043 | 0 | 1 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AffectedLogAtomFrequencies` | list 1,043 | 1,043 (1.88%) | 98.12% | 0 | 0 | 0 | 862 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AffectedLogAtomFrequencies[]` | int 7,606 | 1,043 (1.88%) | 98.12% | 0 | 0 | 0 | 668 | `7` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AffectedLogAtomPaths` | list 55,558 | 55,558 (100.00%) | 0.00% | 0 | 421 | 0 | 308 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AffectedLogAtomPaths[]` | str 105,027 | 55,137 (99.24%) | 0.76% | 0 | 0 | 0 | 1309 | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AffectedLogAtomValues` | list 47,722 | 47,722 (85.90%) | 14.10% | 0 | 0 | 0 | ~4127 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AffectedLogAtomValues[]` | float 166, list 7,606, str 50,786 | 47,722 (85.90%) | 14.10% | 0 | 0 | 0 | ~3511 scalar, 297 container | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AffectedLogAtomValues[][]` | str 24,852 | 1,043 (1.88%) | 98.12% | 0 | 0 | 0 | 324 | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnalysisComponentIdentifier` | int 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 34 | `7` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnalysisComponentName` | str 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 34 | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnalysisComponentType` | str 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 9 | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores` | list 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 176 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[]` | dict 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 176 | `{…}` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData` | dict 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 176 | `{…}` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData.New` | dict 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 176 | `{…}` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData.New.Avg` | float 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 176 | `1.25` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData.New.N` | int 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 1 | `7` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData.New.Var` | float 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 176 | `1.25` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData.Old` | dict 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 68 | `{…}` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData.Old.Avg` | float 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 68 | `1.25` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData.Old.N` | int 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 27 | `7` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].AnalysisData.Old.Var` | float 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 68 | `1.25` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.AnomalyScores[].Path` | str 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 1 | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.CriticalValue` | float 1,891 | 1,891 (3.40%) | 96.60% | 0 | 0 | 0 | 1605 | `1.25` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.DebugMode` | bool 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 1 | `true` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.IDpaths` | list 166 | 166 (0.30%) | 99.70% | 0 | 166 | 0 | 1 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.IDvalues` | list 166 | 166 (0.30%) | 99.70% | 0 | 166 | 0 | 1 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.Message` | str 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 9 | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.MinBinElements` | int 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 1 | `7` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.MinBinTime` | int 176 | 176 (0.32%) | 99.68% | 0 | 0 | 0 | 1 | `7` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.MissingCharacters` | list 10,612 | 10,612 (19.10%) | 80.90% | 0 | 0 | 0 | 160 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.MissingCharacters[]` | str 11,910 | 10,612 (19.10%) | 80.90% | 0 | 0 | 0 | 79 | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.PersistenceFileName` | str 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 34 | `"<redacted>"` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.ProbabilityThreshold` | float 1,891 | 1,891 (3.40%) | 96.60% | 0 | 0 | 0 | 2 | `1.25` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.Range` | list 166 | 166 (0.30%) | 99.70% | 0 | 0 | 0 | 166 | `[…]` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.Range[]` | float 332 | 166 (0.30%) | 99.70% | 0 | 0 | 0 | 153 | `1.25` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `AnalysisComponent.TrainingMode` | bool 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 2 | `true` | Thông tin detector AMiner | Ngoài cohort training | Detector/environment | CONTEXT_ONLY |
| `CountData` | dict 1,043 | 1,043 (1.88%) | 98.12% | 0 | 0 | 0 | 798 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `CountData.Confidence` | float 1,011, int 32 | 1,043 (1.88%) | 98.12% | 0 | 0 | 0 | 797 | `7` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `CountData.ConfidenceFactor` | float 1,043 | 1,043 (1.88%) | 98.12% | 0 | 0 | 0 | 2 | `1.25` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `FrequencyData` | dict 322 | 322 (0.58%) | 99.42% | 0 | 0 | 0 | 317 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `FrequencyData.Confidence` | float 199 | 199 (0.36%) | 99.64% | 0 | 0 | 0 | 195 | `1.25` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `FrequencyData.ConfidenceFactor` | float 322 | 322 (0.58%) | 99.42% | 0 | 0 | 0 | 2 | `1.25` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `FrequencyData.ExpectedLogAtomValuesFrequency` | float 322 | 322 (0.58%) | 99.42% | 0 | 0 | 0 | 171 | `1.25` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `FrequencyData.ExpectedLogAtomValuesFrequencyRange` | list 322 | 322 (0.58%) | 99.42% | 0 | 0 | 0 | 176 | `[…]` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `FrequencyData.ExpectedLogAtomValuesFrequencyRange[]` | float 644 | 322 (0.58%) | 99.42% | 0 | 0 | 0 | 225 | `1.25` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `FrequencyData.LogAtomValuesFrequency` | int 322 | 322 (0.58%) | 99.42% | 0 | 0 | 0 | 245 | `7` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `FrequencyData.WindowSize` | int 322 | 322 (0.58%) | 99.42% | 0 | 0 | 0 | 1 | `7` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `LogData` | dict 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | ~54098 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `LogData.DetectionTimestamp` | list 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | ~9069 | `[…]` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `LogData.DetectionTimestamp[]` | float 7,574, int 47,984 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | ~9002 | `1.25` | Thông tin log nguồn AMiner | Ngoài cohort training | Tùy detector | CONTEXT_ONLY |
| `LogData.LogLinesCount` | int 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `7` | Thông tin log nguồn AMiner | Ngoài cohort training | Tùy detector | CONTEXT_ONLY |
| `LogData.LogResources` | list 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 23 | `[…]` | Vị trí hoặc nội dung log gốc | Parser/lineage nội bộ | Marker, path, bí mật | DROP |
| `LogData.LogResources[]` | str 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | 23 | `"<redacted>"` | Vị trí hoặc nội dung log gốc | Parser/lineage nội bộ | Marker, path, bí mật | DROP |
| `LogData.RawLogData` | list 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | ~53727 | `[…]` | Vị trí hoặc nội dung log gốc | Parser/lineage nội bộ | Marker, path, bí mật | DROP |
| `LogData.RawLogData[]` | str 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | ~53603 | `"<redacted>"` | Vị trí hoặc nội dung log gốc | Parser/lineage nội bộ | Marker, path, bí mật | DROP |
| `LogData.Timestamps` | list 55,558 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | ~9069 | `[…]` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `LogData.Timestamps[]` | float 7,574, int 47,984 | 55,558 (100.00%) | 0.00% | 0 | 0 | 0 | ~9002 | `1.25` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |

### Wazuh raw local

| Path | Type và số giá trị | Có | Thiếu % | Null | Rỗng | Sai kiểu | Cardinality | Ví dụ | Ý nghĩa | Online | Leakage | Quyết định |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `@timestamp` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |
| `_source` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |
| `agent` | dict 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `agent.id` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `agent.ip` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `agent.name` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `data` | dict 874 | 874 (93.58%) | 6.42% | 0 | 0 | 0 | 202 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `data.alert` | dict 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 8 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.alert.action` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.category` | str 35 | 35 (3.75%) | 96.25% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.gid` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata` | dict 70 | 70 (7.49%) | 92.51% | 0 | 0 | 0 | 4 | `{…}` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.confidence` | list 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.confidence[]` | str 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.created_at` | list 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.created_at[]` | str 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.mitre` | list 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.mitre[]` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.mitre_technique` | list 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 2 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.mitre_technique[]` | str 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 2 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.signature_severity` | list 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | KEEP |
| `data.alert.metadata.signature_severity[]` | str 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.tag` | list 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.tag[]` | str 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.updated_at` | list 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `[…]` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.metadata.updated_at[]` | str 1 | 1 (0.11%) | 99.89% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.rev` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.severity` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | KEEP |
| `data.alert.signature` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 8 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | CONTEXT_ONLY |
| `data.alert.signature_id` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 8 | `"<redacted>"` | Metadata signature Suricata | Rule-aware hoặc hiển thị | Cao | KEEP |
| `data.app_proto` | str 70 | 70 (7.49%) | 92.51% | 0 | 0 | 0 | 3 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.dest_ip` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 2 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.dest_port` | str 142 | 142 (15.20%) | 84.80% | 0 | 0 | 0 | 75 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.direction` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 2 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.dstip` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |
| `data.dstport` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |
| `data.dstuser` | str 724 | 724 (77.52%) | 22.48% | 0 | 0 | 0 | 2 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.euid` | str 102 | 102 (10.92%) | 89.08% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `data.event_type` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 1 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.flow` | dict 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 137 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.flow.bytes_toclient` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 4 | `"<redacted>"` | Metadata/counter flow tại thời điểm EVE emit | Không coi là flow đã hoàn tất | Timing, khác capture | UNVERIFIED |
| `data.flow.bytes_toserver` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 7 | `"<redacted>"` | Metadata/counter flow tại thời điểm EVE emit | Không coi là flow đã hoàn tất | Timing, khác capture | UNVERIFIED |
| `data.flow.dest_ip` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 2 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.flow.dest_port` | str 142 | 142 (15.20%) | 84.80% | 0 | 0 | 0 | 75 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.flow.pkts_toclient` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata/counter flow tại thời điểm EVE emit | Không coi là flow đã hoàn tất | Timing, khác capture | UNVERIFIED |
| `data.flow.pkts_toserver` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata/counter flow tại thời điểm EVE emit | Không coi là flow đã hoàn tất | Timing, khác capture | UNVERIFIED |
| `data.flow.src_ip` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 2 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.flow.src_port` | str 142 | 142 (15.20%) | 84.80% | 0 | 0 | 0 | 133 | `"<redacted>"` | Source port theo decoder/EVE | Context cho canonical event | Fingerprint | CONTEXT_ONLY |
| `data.flow.start` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 135 | `"<redacted>"` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `data.flow_id` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 135 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.http` | dict 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 5 | `{…}` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.hostname` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.http.http_content_type` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.http_method` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.http.http_port` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.http_user_agent` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.http.length` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu giao dịch/HTTP theo producer | Theo subtype, cần parity | Có thể mang marker | UNVERIFIED |
| `data.http.protocol` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.http.status` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 1 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.http.url` | str 37 | 37 (3.96%) | 96.04% | 0 | 0 | 0 | 5 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.icmp_code` | str 4 | 4 (0.43%) | 99.57% | 0 | 0 | 0 | 2 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.icmp_type` | str 4 | 4 (0.43%) | 99.57% | 0 | 0 | 0 | 2 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.in_iface` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.ip_v` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.pkt_src` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.proto` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 3 | `"<redacted>"` | Protocol, subtype, destination port hoặc HTTP semantics | Theo cohort và normalize | Fingerprint gián tiếp | KEEP |
| `data.protocol` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |
| `data.src_ip` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 2 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.src_port` | str 142 | 142 (15.20%) | 84.80% | 0 | 0 | 0 | 133 | `"<redacted>"` | Source port theo decoder/EVE | Context cho canonical event | Fingerprint | CONTEXT_ONLY |
| `data.srcip` | str 720 | 720 (77.09%) | 22.91% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.srcport` | str 534 | 534 (57.17%) | 42.83% | 0 | 0 | 0 | 50 | `"<redacted>"` | Source port theo decoder/EVE | Context cho canonical event | Fingerprint | CONTEXT_ONLY |
| `data.srcuser` | str 2 | 2 (0.21%) | 99.79% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.tc_progress` | str 69 | 69 (7.39%) | 92.61% | 0 | 0 | 0 | 2 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.timestamp` | str 146 | 146 (15.63%) | 84.37% | 0 | 0 | 0 | 137 | `"<redacted>"` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `data.tls` | dict 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3` | dict 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3.hash` | str 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3.string` | str 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3s` | dict 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `{…}` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3s.hash` | str 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja3s.string` | str 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.ja4` | str 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.sni` | str 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tls.version` | str 32 | 32 (3.43%) | 96.57% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.ts_progress` | str 69 | 69 (7.39%) | 92.61% | 0 | 0 | 0 | 2 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tty` | str 102 | 102 (10.92%) | 89.08% | 0 | 0 | 0 | 1 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `data.tx_id` | str 69 | 69 (7.39%) | 92.61% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh/tài nguyên hoặc text theo source | Ghép hoặc giữ hạn chế | Môi trường hoặc marker | DROP |
| `data.uid` | str 106 | 106 (11.35%) | 88.65% | 0 | 0 | 0 | 1 | `"<redacted>"` | Dữ liệu hệ thống hoặc xác thực theo decoder | Theo decoder, cần parity | Có thể mang định danh | UNVERIFIED |
| `decoder` | dict 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 5 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `decoder.name` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 3 | `"<redacted>"` | Decoder hoặc kênh nhập log | Định tuyến. Decoder family cần parity | Fingerprint ruleset | CONTEXT_ONLY |
| `decoder.parent` | str 626 | 626 (67.02%) | 32.98% | 0 | 0 | 0 | 2 | `"<redacted>"` | Decoder hoặc kênh nhập log | Định tuyến. Decoder family cần parity | Fingerprint ruleset | CONTEXT_ONLY |
| `full_log` | str 931 | 931 (99.68%) | 0.32% | 0 | 0 | 0 | 931 | `"<redacted>"` | Vị trí hoặc nội dung log gốc | Parser/lineage nội bộ | Marker, path, bí mật | DROP |
| `id` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 934 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `input.type` | — | 0 (0.00%) | 100.00% | 0 | 0 | 0 | — | — | Chưa xuất hiện | Chưa xác minh | — | UNVERIFIED |
| `location` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 3 | `"<redacted>"` | Vị trí hoặc nội dung log gốc | Parser/lineage nội bộ | Marker, path, bí mật | DROP |
| `manager` | dict 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `manager.name` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `predecoder` | dict 788 | 788 (84.37%) | 15.63% | 0 | 0 | 0 | 214 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `predecoder.hostname` | str 788 | 788 (84.37%) | 15.63% | 0 | 0 | 0 | 1 | `"<redacted>"` | Định danh observer/record/export | Ghép hoặc lineage | Fingerprint môi trường | DROP |
| `predecoder.program_name` | str 788 | 788 (84.37%) | 15.63% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata trích từ log gốc | Parser theo nguồn | Dấu vết môi trường | CONTEXT_ONLY |
| `predecoder.timestamp` | str 788 | 788 (84.37%) | 15.63% | 0 | 0 | 0 | 214 | `"<redacted>"` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |
| `previous_output` | str 83 | 83 (8.89%) | 91.11% | 0 | 0 | 0 | 82 | `"<redacted>"` | Trường tùy nguồn hoặc cấu hình sensor | Cần kiểm parser và semantics | Chưa xác minh | UNVERIFIED |
| `rule` | dict 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 856 | `{…}` | Object chứa các path con | Adapter, theo subtype | Tùy field con | CONTEXT_ONLY |
| `rule.description` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 19 | `"<redacted>"` | Mô tả rule | Hiển thị | Rất cao | CONTEXT_ONLY |
| `rule.firedtimes` | int 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 376 | `7` | Bộ đếm rule Wazuh chịu reset/lifecycle | Hiển thị | Cao | CONTEXT_ONLY |
| `rule.frequency` | int 29 | 29 (3.10%) | 96.90% | 0 | 0 | 0 | 3 | `7` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.gdpr` | list 669 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 2 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.gdpr[]` | str 1,330 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 2 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.gpg13` | list 726 | 726 (77.73%) | 22.27% | 0 | 0 | 0 | 4 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.gpg13[]` | str 749 | 726 (77.73%) | 22.27% | 0 | 0 | 0 | 3 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.groups` | list 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 16 | `[…]` | Nhóm rule Wazuh | Rule-aware | Cao | KEEP |
| `rule.groups[]` | str 3,209 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 24 | `"<redacted>"` | Nhóm rule Wazuh | Rule-aware | Cao | KEEP |
| `rule.hipaa` | list 669 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 1 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.hipaa[]` | str 669 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 1 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.id` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 18 | `"<redacted>"` | Mã rule Wazuh | Rule-aware | Cao | KEEP |
| `rule.level` | int 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 7 | `7` | Mức rule Wazuh | Rule-aware | Cao | KEEP |
| `rule.mail` | bool 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 2 | `true` | Cờ gửi mail của rule | Metadata | Ruleset | DROP |
| `rule.mitre` | dict 867 | 867 (92.83%) | 7.17% | 0 | 0 | 0 | 9 | `{…}` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.id` | list 867 | 867 (92.83%) | 7.17% | 0 | 0 | 0 | 9 | `[…]` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.id[]` | str 1,284 | 867 (92.83%) | 7.17% | 0 | 0 | 0 | 8 | `"<redacted>"` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.tactic` | list 867 | 867 (92.83%) | 7.17% | 0 | 0 | 0 | 6 | `[…]` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.tactic[]` | str 1,308 | 867 (92.83%) | 7.17% | 0 | 0 | 0 | 8 | `"<redacted>"` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.technique` | list 867 | 867 (92.83%) | 7.17% | 0 | 0 | 0 | 9 | `[…]` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.mitre.technique[]` | str 1,284 | 867 (92.83%) | 7.17% | 0 | 0 | 0 | 8 | `"<redacted>"` | MITRE theo ruleset | Hiển thị / tùy chọn rule-aware | Rất cao | CONTEXT_ONLY |
| `rule.nist_800_53` | list 669 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 3 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.nist_800_53[]` | str 1,350 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 4 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.pci_dss` | list 669 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 4 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.pci_dss[]` | str 1,342 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 4 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.tsc` | list 669 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 2 | `[…]` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `rule.tsc[]` | str 2,668 | 669 (71.63%) | 28.37% | 0 | 0 | 0 | 4 | `"<redacted>"` | Metadata/tags tuân thủ của rule | Hiển thị | Ruleset | CONTEXT_ONLY |
| `timestamp` | str 934 | 934 (100.00%) | 0.00% | 0 | 0 | 0 | 398 | `"<redacted>"` | Clock theo producer hoặc cửa sổ flow | Định tuyến/rolling khi biết clock origin | Lịch/replay | CONTEXT_ONLY |

## 9. Wazuh Compatibility Matrix

Mẫu số 2,600,263 public Wazuh envelope và 934 alert local. Các tỷ lệ bao gồm record thiếu theo subtype. EXACT chỉ áp dụng cho ngữ nghĩa field nêu rõ trong cohort đã quan sát. Thiếu một path trong AIT không thể dùng làm bằng chứng train cho feature local tương ứng.

| AIT feature path | Local Wazuh path | AIT coverage | Local coverage | Compatibility | Ngữ nghĩa | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| `@timestamp` | `timestamp` | 2,600,263 (100.00%) | 934 (100.00%) | INCOMPATIBLE | Clock AIT của export so với Wazuh raw. Giữ hai nguồn riêng | CONTEXT_ONLY |
| `_source` | `_source` | 0 (0.00%) | 0 (0.00%) | UNVERIFIED | Wrapper chỉ dự kiến cho search hit. Cần export/mapping thực | CONTEXT_ONLY |
| `agent.id` | `agent.id` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | DROP |
| `agent.ip` | `agent.ip` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Địa chỉ agent, không đồng nhất endpoint | DROP khỏi X |
| `agent.name` | `agent.name` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | DROP |
| `data.alert.severity` | `data.alert.severity` | 306,635 (11.79%) | 146 (15.63%) | PARTIAL | Mức signature, producer/ruleset cần pin | KEEP rule-aware |
| `data.alert.signature` | `data.alert.signature` | 306,635 (11.79%) | 146 (15.63%) | PARTIAL | Tên signature khác vocabulary | CONTEXT_ONLY |
| `data.alert.signature_id` | `data.alert.signature_id` | 306,635 (11.79%) | 146 (15.63%) | PARTIAL | SID cùng kiểu vai trò, catalog/ruleset khác | KEEP rule-aware |
| `data.app_proto` | `data.app_proto` | 306,576 (11.79%) | 70 (7.49%) | DERIVABLE | App protocol EVE. Normalize enum | KEEP |
| `data.audit` | `data.audit` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.auid` | `data.audit.auid` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.command` | `data.audit.command` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.euid` | `data.audit.euid` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.exe` | `data.audit.exe` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.gid` | `data.audit.gid` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.id` | `data.audit.id` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.pid` | `data.audit.pid` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.session` | `data.audit.session` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.type` | `data.audit.type` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.audit.uid` | `data.audit.uid` | 112 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dest_ip` | `data.dest_ip` | 306,635 (11.79%) | 146 (15.63%) | EXACT | Địa chỉ đích EVE subtype. Dùng để correlation | DROP khỏi X |
| `data.dest_port` | `data.dest_port` | 306,635 (11.79%) | 142 (15.20%) | DERIVABLE | EVE destination port, parse số nguyên và kiểm range | KEEP |
| `data.dns` | `data.dns` | 92,415 (3.55%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dns.query` | `data.dns.query` | 92,415 (3.55%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dns.query[]` | `data.dns.query[]` | 92,415 (3.55%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dns.query[].id` | `data.dns.query[].id` | 92,415 (3.55%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dns.query[].rrname` | `data.dns.query[].rrname` | 92,415 (3.55%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dns.query[].rrtype` | `data.dns.query[].rrtype` | 92,415 (3.55%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dns.query[].tx_id` | `data.dns.query[].tx_id` | 92,415 (3.55%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dns.query[].type` | `data.dns.query[].type` | 92,415 (3.55%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.dstip` | `data.dstip` | 307,857 (11.84%) | 0 (0.00%) | MISSING | Giá trị phụ thuộc decoder, cần direction review | CONTEXT_ONLY nếu có |
| `data.dstport` | `data.dstport` | 0 (0.00%) | 0 (0.00%) | MISSING | Port tùy decoder, không tự suy diễn `dest_port` | UNVERIFIED |
| `data.dstuser` | `data.dstuser` | 1,045 (0.04%) | 724 (77.52%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | DROP |
| `data.event_type` | `data.event_type` | 306,635 (11.79%) | 146 (15.63%) | EXACT | Cùng subtype EVE alert đã xác nhận ở data/full_log | KEEP nếu cần |
| `data.http` | `data.http` | 3,978 (0.15%) | 37 (3.96%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | UNVERIFIED |
| `data.http.hostname` | `data.http.hostname` | 3,599 (0.14%) | 37 (3.96%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | DROP |
| `data.http.http_content_type` | `data.http.http_content_type` | 206 (0.01%) | 37 (3.96%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | UNVERIFIED |
| `data.http.http_method` | `data.http.http_method` | 3,599 (0.14%) | 37 (3.96%) | DERIVABLE | HTTP method trong EVE, kiểm enum | KEEP |
| `data.http.http_port` | `data.http.http_port` | 379 (0.01%) | 37 (3.96%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | UNVERIFIED |
| `data.http.http_refer` | `data.http.http_refer` | 20 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.http.http_user_agent` | `data.http.http_user_agent` | 3,597 (0.14%) | 37 (3.96%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | DROP |
| `data.http.length` | `data.http.length` | 3,978 (0.15%) | 37 (3.96%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | UNVERIFIED |
| `data.http.protocol` | `data.http.protocol` | 3,599 (0.14%) | 37 (3.96%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | KEEP |
| `data.http.redirect` | `data.http.redirect` | 12 (0.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `data.http.status` | `data.http.status` | 1,231 (0.05%) | 37 (3.96%) | DERIVABLE | HTTP response code -> family. Missing giữ nguyên | KEEP |
| `data.http.url` | `data.http.url` | 3,978 (0.15%) | 37 (3.96%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | DROP |
| `data.proto` | `data.proto` | 306,635 (11.79%) | 146 (15.63%) | DERIVABLE | EVE protocol, uppercase, ràng buộc enum và unknown | KEEP |
| `data.protocol` | `data.protocol` | 1,696,191 (65.23%) | 0 (0.00%) | MISSING | Có thể khác `proto` về semantics. Map sau khi biết decoder | CONTEXT_ONLY nếu có |
| `data.src_ip` | `data.src_ip` | 306,635 (11.79%) | 146 (15.63%) | EXACT | Địa chỉ nguồn EVE subtype. Dùng để correlation | DROP khỏi X |
| `data.src_port` | `data.src_port` | 306,635 (11.79%) | 142 (15.20%) | DERIVABLE | EVE source port, parse số nguyên và kiểm range | CONTEXT_ONLY |
| `data.srcip` | `data.srcip` | 2,007,556 (77.21%) | 720 (77.09%) | PARTIAL | Giá trị phụ thuộc họ decoder. Không fallback mù sang EVE src_ip | CONTEXT_ONLY |
| `data.srcport` | `data.srcport` | 2,781 (0.11%) | 534 (57.17%) | PARTIAL | Port tùy decoder, không tự suy diễn `src_port` | CONTEXT_ONLY |
| `data.srcuser` | `data.srcuser` | 1,915 (0.07%) | 2 (0.21%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | DROP |
| `data.timestamp` | `data.timestamp` | 306,635 (11.79%) | 146 (15.63%) | EXACT | Timestamp sự kiện EVE trong subtype đã kiểm. Normalize offset | CONTEXT_ONLY |
| `decoder.name` | `decoder.name` | 2,599,837 (99.98%) | 934 (100.00%) | PARTIAL | Tên decoder tùy ruleset, cần map family | CONTEXT_ONLY |
| `full_log` | `full_log` | 2,293,628 (88.21%) | 931 (99.68%) | PARTIAL | Cùng vai trò payload log. Dialect/clock khác subtype | DROP raw text |
| `input.type` | `input.type` | 2,600,263 (100.00%) | 0 (0.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY nếu có |
| `location` | `location` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Location gốc khác path cấu hình. Sửa theo logical source | CONTEXT_ONLY |
| `manager.name` | `manager.name` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | DROP |
| `rule.description` | `rule.description` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Mô tả theo versions/ruleset và có thể chứa nội dung đặc thù | CONTEXT_ONLY |
| `rule.firedtimes` | `rule.firedtimes` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Cùng kiểu đếm ruleset. Reset behavior chưa kiểm | CONTEXT_ONLY |
| `rule.groups` | `rule.groups` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Mảng nhóm cùng vai trò. Vocabulary cấu hình riêng | KEEP nhóm đã map |
| `rule.id` | `rule.id` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Tên miền rule/producer khác. Dùng namespace | KEEP rule-aware |
| `rule.level` | `rule.level` | 2,600,263 (100.00%) | 934 (100.00%) | PARTIAL | Cùng mức rule Wazuh. Ngưỡng/tập rule tạo phân bố khác | KEEP rule-aware |
| `rule.mitre.id` | `rule.mitre.id` | 403,026 (15.50%) | 867 (92.83%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY |
| `rule.mitre.tactic` | `rule.mitre.tactic` | 403,026 (15.50%) | 867 (92.83%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY |
| `rule.mitre.technique` | `rule.mitre.technique` | 403,026 (15.50%) | 867 (92.83%) | PARTIAL | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | CONTEXT_ONLY |
| `timestamp` | `timestamp` | 0 (0.00%) | 934 (100.00%) | MISSING | Cần đối chiếu producer/decoder và version. Tên path chỉ hỗ trợ định vị | UNVERIFIED |


| Corpus / source | N | Alert lineage tối thiểu | Tuple EVE đủ | EVE clock có | SID có | HTTP method + status có | MITRE id có | Nhóm auth failure proxy |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AIT / Suricata EVE | 306,635 | 306,635 (100.00%) | 306,635 (100.00%) | 306,635 (100.00%) | 306,635 (100.00%) | 1,202 (0.39%) | 0 (0.00%) | 0 (0.00%) |
| AIT / Suricata fast | 306,723 | 306,723 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| AIT / Wazuh native | 1,986,905 | 1,986,905 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 403,026 (20.28%) | 2,287 (0.12%) |
| Local / Suricata EVE | 146 | 146 (100.00%) | 142 (97.26%) | 146 (100.00%) | 146 (100.00%) | 37 (25.34%) | 143 (97.95%) | 1 (0.68%) |
| Local / Wazuh native | 788 | 788 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 724 (91.88%) | 776 (98.48%) |

- AIT NDJSON phẳng có `@timestamp`. Raw local `alerts.json` là document Wazuh phẳng và chứa `timestamp`. Wazuh Indexer search hit có thể bọc `_source` và thêm metadata mapping. Khả năng nhận wrapper thuộc adapter và cần kiểm bằng một export được phép gồm mapping, source document và raw log tương ứng. Trong môi trường audit, đường dẫn manager chuẩn `/var/ossec/logs/alerts/alerts.json` không đọc được. Dữ liệu kiểm toán không có capture xác thực Indexer live. [Wazuh Indexer](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-indices.html).
- `wazuh/ossec.conf.snippet`, `wazuh/rules/local_rules.xml` và `suricata/local.rules` cho biết repo có ingestion và ruleset tùy chỉnh. README repo mô tả cấu hình lab Wazuh Docker v4.9.0. Các local rule ID quan sát được là bằng chứng khác biệt vocabulary. Build Wazuh, Suricata, ruleset hash triển khai và cấu hình threshold live hiện **UNKNOWN**. Giữ namespace producer/ruleset trong metadata và khóa version khi kiểm parity.
- `data.src_ip`/ `data.dest_ip` và các port trong EVE biểu diễn hướng của record Suricata. `data.srcip`/ `data.dstip` có ngữ nghĩa phụ thuộc decoder và chỉ map sang network endpoints khi decoder/provenance xác nhận. `agent.ip` là địa chỉ observer. `data.id` của fast chỉ được tách SID từ chuỗi `GID:SID:REV` khi đã xác định decoder/source.

## 10. Data Leakage

| Nguồn | Nguy cơ | Xử lý |
| --- | --- | --- |
| Rule ID, description, groups, MITRE, signature, severity | Học ruleset hoặc mô tả trực tiếp hành vi. Vocabulary giữa lab lệch nhau | Đặt trong nhánh rule-only/rule-aware riêng. Bỏ raw text description khỏi X mặc định. Không dùng các trường này tạo target. |
| Scenario, filename, `location`, host, agent, manager, IP, flow ID | Nhận dạng môi trường, lịch hoặc lần mô phỏng | Scenario chỉ để split. Các khóa định danh dùng correlation và history theo giới hạn, không one-hot hoặc hash vào X. Path chỉ định tuyến theo họ log đã chuẩn hóa. |
| Full log, URL, command, DNS name, user-agent, username | Marker đặc thù, bí mật hoặc token. Dễ học thuộc replay | Chỉ trích kiểu sự kiện, method/status và cờ có dữ liệu từ parser allowlist. Bỏ text nguyên văn, hostname, tên user và payload. |
| Absolute event/index time, khoảng cách đến phase, interval membership, nhãn gốc | Mô hình khôi phục lịch tấn công hoặc target | Giữ timestamp chỉ cho ordered state/evaluation. Loại khỏi X mọi biến suy ra từ CSV và mọi thành viên của split manifest. |
| Arrivals tương lai, window centered, thống kê episode, preprocess toàn bộ corpus | Leakage temporal và giữa fold | Cửa sổ lùi theo thời điểm khả dụng, stable tie-break theo arrival. Đóng băng mọi transformer, sampling, calibrator và threshold trước test. |
| Same event/copy, template dominance | Rò giữa split hoặc phóng đại n hiệu dụng | Kiểm fingerprint và template overlap theo mục 7/12. Leave-type-out làm stress test, chấm riêng unseen rule types. |

Rule-only baseline dùng IDs theo namespace, nhóm, level và SID khi có, cộng unknown category. So sánh prior → context-only → context + history → rule-only → rule + context → rule + context + history trên cùng tập và cùng cohort. Chênh lệch so với rule-only cho thấy giá trị bổ sung trên target yếu. Rule-aware có thể hữu ích cho triage, còn khả năng phát hiện tấn công độc lập cần annotation event-level và telemetry tương ứng.

## 11. Distribution Shift

| Tín hiệu | AIT | Local |
| --- | --- | --- |
| auth proxy | 279,504 (10.75%) | 789 (84.48%) |
| SSH proxy | 90 (0.00%) | 678 (72.59%) |
| HTTP proxy | 1,702,860 (65.49%) | 37 (3.96%) |
| DNS proxy | 92,415 (3.55%) | 0 (0.00%) |
| Wazuh native | 1,986,905 (76.41%) | 788 (84.37%) |
| Suricata EVE | 306,635 (11.79%) | 146 (15.63%) |
| Suricata fast | 306,723 (11.80%) | 0 (0.00%) |
| Suricata other | 0 (0.00%) | 0 (0.00%) |

Auth proxy dùng decoder `sshd/pam/sudo/dovecot/unix_chkpwd` hoặc nhóm có chữ authentication. SSH proxy dùng decoder sshd hoặc app protocol SSH. HTTP proxy dùng web decoder, app protocol hoặc presence HTTP. DNS dùng app protocol, object DNS hoặc log dnsmasq. Các proxy có thể đồng thời đúng và phụ thuộc cấu hình decoder. `rule.groups` đếm presence mỗi group theo record nên tổng có thể vượt 100%. `None` trong distribution là field thiếu/null.

| Phân bố | AIT top (N W+S) | Local top (N local) | Giá trị local-only / AIT-only | Local row/group incidence của category mới |
| --- | --- | --- | --- | --- |
| Rule level | `5` 1,576,278 (60.62%), `3` 592,722 (22.79%), `6` 297,682 (11.45%), `10` 131,272 (5.05%), `11` 1,667 (0.06%), `8` 629 (0.02%), `4` 13 (0.00%) | `5` 560 (59.96%), `10` 172 (18.42%), `12` 96 (10.28%), `8` 57 (6.10%), `14` 36 (3.85%), `3` 11 (1.18%), `7` 2 (0.21%) | 3 / 3 | 134 (14.35%) |
| Decoder | `web-accesslog` 1,696,191 (65.23%), `snort` 306,723 (11.80%), `json` 306,635 (11.79%), `dovecot` 277,989 (10.69%), `freshclam` 8,407 (0.32%), `apache-errorlog` 2,691 (0.10%), `pam` 956 (0.04%), `None` 426 (0.02%) | `sshd` 678 (72.59%), `json` 146 (15.63%), `pam` 110 (11.78%) | 0 / 8 | 0 (0.00%) |
| Rule groups top | `web` 1,698,882 (65.34%), `accesslog` 1,693,904 (65.14%), `attack` 1,574,330 (60.55%), `ids` 613,358 (23.59%), `suricata` 306,635 (11.79%), `dovecot` 277,989 (10.69%), `authentication_success` 277,040 (10.65%), `recon` 121,838 (4.69%) | `syslog` 788 (84.37%), `authentication_failed` 693 (74.20%), `sshd` 532 (56.96%), `soc_lab` 173 (18.52%), `access_control` 136 (14.56%), `pam` 105 (11.24%), `authentication_failures` 84 (8.99%), `suricata` 77 (8.24%) | 12 / 16 | 634 (67.88%) |
| Alert type top | `Wazuh native:31101` 1,571,313 (60.43%), `Wazuh native:9701` 276,855 (10.65%), `Wazuh native:31151` 121,794 (4.68%), `Suricata fast:2230010` 105,086 (4.04%), `Suricata fast:2230003` 105,060 (4.04%), `Suricata EVE:2230010` 105,043 (4.04%), `Suricata EVE:2230003` 105,016 (4.04%), `Suricata EVE:2027863` 91,761 (3.53%) | `Wazuh native:5760` 411 (44.00%), `Wazuh native:5503` 87 (9.31%), `Wazuh native:2502` 76 (8.14%), `Suricata EVE:1000002` 71 (7.60%), `Wazuh native:2501` 60 (6.42%), `Wazuh native:100110` 58 (6.21%), `Wazuh native:5758` 57 (6.10%), `Suricata EVE:1000004` 37 (3.96%) | 15 / 77 | 769 (82.33%) |
| Rule ID top | `31101` 1,571,313 (60.43%), `86601` 306,635 (11.79%), `20101` 295,032 (11.35%), `9701` 276,855 (10.65%), `31151` 121,794 (4.68%), `52507` 8,407 (0.32%), `20152` 7,036 (0.27%), `20151` 2,362 (0.09%) | `5760` 411 (44.00%), `5503` 87 (9.31%), `2502` 76 (8.14%), `100102` 71 (7.60%), `2501` 60 (6.42%), `100110` 58 (6.21%), `5758` 57 (6.10%), `100001` 37 (3.96%) | 12 / 25 | 766 (82.01%) |
| EVE subtype | `None` 2,293,628 (88.21%), `alert` 306,635 (11.79%) | `None` 788 (84.37%), `alert` 146 (15.63%) | 0 / 0 | 0 (0.00%) |

Alert types chỉ xuất hiện ở local, top theo volume là `Wazuh native:5760` 411 (44.00%), `Wazuh native:2502` 76 (8.14%), `Suricata EVE:1000002` 71 (7.60%), `Wazuh native:100110` 58 (6.21%), `Wazuh native:5758` 57 (6.10%), `Suricata EVE:1000004` 37 (3.96%). Chiều AIT-only là `Wazuh native:31101` 1,571,313 (60.43%), `Wazuh native:9701` 276,855 (10.65%), `Wazuh native:31151` 121,794 (4.68%), `Suricata fast:2230010` 105,086 (4.04%), `Suricata fast:2230003` 105,060 (4.04%), `Suricata EVE:2230010` 105,043 (4.04%). Raw EVE local (ngoài mẫu số Wazuh) theo subtype gồm `flow` 125,628 (99.17%), `stats` 663 (0.52%), `alert` 145 (0.11%), `ssh` 66 (0.05%), `tls` 38 (0.03%), `fileinfo` 37 (0.03%), `http` 37 (0.03%), `mdns` 23 (0.02%), `tftp` 13 (0.01%), `anomaly` 12 (0.01%), `snmp` 10 (0.01%), `dns` 6 (0.00%). Missing/coverage từng feature có ở mục 8–9.


Các cohort EVE theo severity và protocol (đếm row) có phân bố AIT / Suricata EVE `decoder:json` 306,635 (100.00%), `protocol:TCP` 214,205 (69.86%), `severity:3` 213,971 (69.78%), `severity:2` 92,514 (30.17%), `protocol:UDP` 92,430 (30.14%), `severity:1` 150 (0.05%). Local / Suricata EVE `decoder:json` 146 (100.00%), `protocol:TCP` 141 (96.58%), `severity:3` 113 (77.40%), `severity:1` 32 (21.92%), `protocol:ICMP` 4 (2.74%), `protocol:UDP` 1 (0.68%), `severity:2` 1 (0.68%).

Local là captures lab có chọn lọc, gồm các run thu thập alert cấu hình theo mục đích thí nghiệm. Tỷ lệ proxy, rule hoặc log type là mô tả corpus. `unknown` ở bảng vocabulary là chưa thấy trong AIT, kể cả khi local có nhãn MITRE. Coverage live và error rate phân loại là **UNKNOWN**. Dữ liệu local chỉ được dùng cho input validation, coverage, unknown rate, latency/throughput và shadow replay. Accuracy/F1 cần bộ nhãn kiểm chứng riêng.

## 12. Scenario-based Splitting

Đơn vị split là scenario toàn vẹn. Lớp có ít scenario không thể tái tạo bằng random split hoặc chia một episode thành các phần giả độc lập. Mục 5 có ma trận raw phase theo scenario. Cohort chấm thử ở bảng dưới chỉ gồm Wazuh native + Suricata EVE để giảm bản sao fast. Actual dedup nội bộ có thể làm giảm alert counts, vì vậy recheck trước benchmark.

**INFERRED, phương án 5/1/2 tham khảo.** Duyệt đủ 168 tổ hợp. Xếp theo số group kỳ vọng có mặt cả ba tập, số group có alert trong cả hai test scenario, mức hỗ trợ scenario nhỏ nhất trong train, rồi số alert nhỏ nhất theo group ở val/test. Tie-break tên scenario. Các group hỗ trợ ít nhất 5 scenario và 50 alert native/EVE dùng để xếp hạng là `network_service_recon`, `web_recon`, `web_access_execution`, `credential_activity`, `privilege_change`, `exfiltration_window`. Đây là ngưỡng sàng lọc audit đề xuất, cần duyệt lại sau kiểm nhãn và canonical. Tất cả phase được hiển thị dưới đây, kể cả lớp có support yếu.

- Train fox, russellmitchell, shaw, wardbeck, wheeler
- Validation harrison
- Test santos, wilson

| Phase/group | Train alert / scenario / episode | Val alert / scenario / episode | Test alert / scenario / episode |
| --- | --- | --- | --- |
| network_service_recon | 942 / 5 / 10 | 623 / 1 / 2 | 340 / 2 / 4 |
| web_recon | 848,357 / 5 / 10 | 415,923 / 1 / 2 | 435,076 / 2 / 4 |
| web_access_execution | 38 / 4 / 6 | 34 / 1 / 2 | 47 / 2 / 4 |
| credential_activity | 1,384 / 4 / 4 | 800 / 1 / 1 | 1,466 / 2 / 2 |
| privilege_change | 65 / 5 / 5 | 43 / 1 / 1 | 44 / 2 / 2 |
| exfiltration_window | 1,347 / 5 / 5 | 2,303 / 1 / 1 | 2,668 / 2 / 2 |
| cracking | 1,384 / 4 / 4 | 800 / 1 / 1 | 1,466 / 2 / 2 |
| dirb | 832,305 / 5 / 5 | 411,087 / 1 / 1 | 428,581 / 2 / 2 |
| dnsteal | 1,347 / 5 / 5 | 2,303 / 1 / 1 | 2,668 / 2 / 2 |
| network_scans | 566 / 5 / 5 | 184 / 1 / 1 | 162 / 2 / 2 |
| privilege_escalation | 65 / 5 / 5 | 43 / 1 / 1 | 44 / 2 / 2 |
| reverse_shell | 21 / 3 / 3 | 11 / 1 / 1 | 16 / 2 / 2 |
| service_scans | 376 / 5 / 5 | 439 / 1 / 1 | 178 / 2 / 2 |
| service_stop | 0 / 0 / 0 | 2 / 1 / 1 | 0 / 0 / 0 |
| webshell | 17 / 3 / 3 | 23 / 1 / 1 | 31 / 2 / 2 |
| wpscan | 16,052 / 5 / 5 | 4,836 / 1 / 1 | 6,495 / 2 / 2 |

| Cặp | Exact nhóm | Canonical nhóm | Feature nhóm | Template chung | Template union | Template Jaccard |
| --- | --- | --- | --- | --- | --- | --- |
| train ↔ val | 0 | 0 | 2,483 | 37 | 47 | 78.72% |
| train ↔ test | 0 | 0 | 8,232 | 43 | 53 | 81.13% |
| val ↔ test | 0 | 0 | 2,317 | 38 | 50 | 76.00% |

Exact/canonical overlap dùng mọi nguồn public, feature overlap dùng Wazuh + Suricata gồm fast, template Jaccard dùng native/EVE. Scenario tách độc lập ở mức capture nhưng vẫn chia sẻ ứng dụng, detector và kế hoạch mô phỏng. Giữ thêm stress test unseen template/ruleset. Dùng chỉ số theo scenario và gán support N/A khi không có class.

| Raw phase | LOSO folds có test support | LOSO folds thiếu test support | LOSO folds test có nhưng train thiếu |
| --- | --- | --- | --- |
| cracking | 7 | 1 | 0 |
| dirb | 8 | 0 | 0 |
| dnsteal | 8 | 0 | 0 |
| network_scans | 8 | 0 | 0 |
| privilege_escalation | 8 | 0 | 0 |
| reverse_shell | 6 | 2 | 0 |
| service_scans | 8 | 0 | 0 |
| service_stop | 1 | 7 | 1 |
| webshell | 6 | 2 | 0 |
| wpscan | 8 | 0 | 0 |

LOSO khả thi cho nhóm phase có lặp scenario đủ. Dùng holdout theo scenario hoặc nested scenario folds và val-only cho tuning, tuyệt đối không tune từ các fold báo test. Giữ chính sách label, source, canon/dedup và template cap giống nhau giữa các lần so sánh.

## 13. Resource Budget

**VERIFIED.** Ubuntu 24.04 x86_64, máy 4 vCPU Intel Core i7-8850H, RAM 5.873 MiB và khả dụng 3.625 MiB tại thời điểm kiểm tra ban đầu. Swap 4.095 MiB, chưa dùng đáng kể lúc đo. Filesystem 35 GiB, khoảng 9,2 GiB trống ban đầu. Python 3.12.3, NumPy 2.2.6, SciPy 1.15.3, scikit-learn 1.6.1, joblib 1.4.2, threadpoolctl 3.6.0 từ `.venv`. Audit chính dùng stdlib + NumPy để sort fingerprint, một process worker. Phép đối chiếu archive chạy bằng process đọc riêng.

| Phép đo đã chạy | Wall time | Peak RSS |
| --- | --- | --- |
| Streaming chính trên 16 tệp AIT, 40 tệp local và CSV interval | 19:30.95 | 197,920 KiB (193.3 MiB) |
| Đối chiếu archive event annotations với thứ tự JSON | 3:16.99 | 36,324 KiB (35.5 MiB) |
| Kiểm kiểu/coverage theo cohort và cardinality composite | 9:22.40 | 37,964 KiB (37.1 MiB) |
| Kiểm khóa trùng trong archive dẫn xuất | 0:18.78 | 52,460 KiB (51.2 MiB) |
| Tính lại khóa canonical và profile signature fast | 3:46.43 | 188,864 KiB (184.4 MiB) |
| Ghép lại EVE/fast sau chuẩn hóa endpoint có port | 1:08.75 | 53,516 KiB (52.3 MiB) |

Thư mục tạm của audit chính giữ 142,414,290 bytes fingerprint trước sort. Chỉ một fingerprint array được sort tại một thời điểm. File gốc được đọc từng dòng. Số RAM và thời gian đo là của audit, không dùng làm benchmark training.

- **ESTIMATED.** Lần benchmark đầu giới hạn 30–100 nghìn alert train sau lọc theo episode/source/template, giữ nguyên các tập validation/test định trước và phân tích cả phân bố raw lẫn một view ghép sự kiện. Với 100.000 hàng × 256 cột float32, dense ~97,7 MiB. Mọi 2,60 triệu hàng cùng chiều ~2,48 GiB trước overhead. Với 20 nonzero/hàng, CSR float32/int32 ~15,6 MiB cho 100.000 và ~407 MiB cho 2,60 triệu, gồm row pointers. One-hot sparse được giới hạn vocabulary và có bucket unknown. Train matrix và bản chuyển đổi của estimator có thể cùng tồn tại.
- **ESTIMATED.** Trích xuất batch 10–25 nghìn sau projection, một worker lúc đầu, dự trù ~0,5–1,0 GiB RSS cho preprocessing và ~1,0–1,5 GiB peak RSS cho benchmark CPU đầu, đo trên pilot trước khi tăng. Ước tính artifact Logistic tuyến tính 5 classes × 256 cột float64 khoảng 10 KiB trọng số, cộng schema/encoder/manifest khoảng 1–10 MiB tùy vocabulary. Random Forest giới hạn 100 trees, depth 8–12 và min leaf 10–25, dự trù 10–100 MiB cho bundle, phụ thuộc node count. Đặt ngân sách đĩa cho cache/bundle và rollback. Giữ fingerprints và cột canonical theo batch, tránh bản sao JSON. Chi phí fit/latency thực tế **UNKNOWN**.

## 14. Proposed Taxonomy

**INFERRED.** Candidate taxonomy cho interval benchmark. Support đo trên native + EVE trước dedup. Cột tập trung là tỷ trọng scenario lớn nhất. Ngưỡng 5 scenario/50 alert là screen để lập split, không tương đương đủ dữ liệu thực. Kiểm type dominance, episode breadth, holdout coverage và độ tin nhãn trước khi chốt, đặc biệt các group có phase con ít dữ liệu.

| Nhóm phase | Phase gốc | Alerts | Scenario support | Scenario lớn nhất | Đề xuất |
| --- | --- | --- | --- | --- | --- |
| network_service_recon | network_scans, service_scans | 1,905 | 8 | 32.7% | Ứng viên diagnostic |
| web_recon | wpscan, dirb | 1,699,356 | 8 | 25.1% | Ứng viên diagnostic |
| web_access_execution | webshell, reverse_shell | 119 | 7 | 28.6% | Ứng viên diagnostic |
| credential_activity | cracking | 3,650 | 7 | 24.2% | Ứng viên diagnostic |
| privilege_change | privilege_escalation | 152 | 8 | 28.3% | Ứng viên diagnostic |
| exfiltration_window | dnsteal | 6,318 | 8 | 36.5% | Ứng viên diagnostic |
| service_interruption | service_stop | 2 | 1 | — | Hoãn / phân tích riêng |

### Nhánh annotation event có điều kiện

| Annotation chính thức | Native + EVE | Scenario dương | Quyết định thử nghiệm |
| --- | --- | --- | --- |
| attacker_change_user | 22 | 8 | Hoãn tách lớp |
| crack_passwords | 0 | 0 | Hoãn tách lớp |
| dirb | 1,670,616 | 8 | Ứng viên sau review |
| dns_scan | 0 | 0 | Hoãn tách lớp |
| dnsteal | 72,890 | 2 | Hoãn tách lớp |
| escalated_sudo_command | 56 | 8 | Ứng viên sau review |
| online_cracking | 6 | 2 | Hoãn tách lớp |
| service_scan | 258 | 7 | Ứng viên sau review |
| webshell_cmd | 0 | 0 | Hoãn tách lớp |
| wpscan | 27,288 | 8 | Ứng viên sau review |

Có thể thử supervised classification **trên tập alert dương annotated** sau khi xác nhận mapping/provenance, có tùy chọn gộp `attacker_change_user` và `escalated_sudo_command` thành hành vi privilege change đã duyệt. Đây là benchmark conditional-on-annotated. Để dùng trên mọi alert cần verified negatives hoặc phương pháp positive–unlabeled có assumptions và test phù hợp. `dnsteal` dương native/EVE tập trung ở hai scenario, dù tổng count cao. `webshell_cmd` chưa có support native/EVE trong archive. Nhãn `dirb` chiếm 1,688,945 (92.94%) trong các dòng annotated, nên phải ưu tiên episode, độ tin liên kết và lớp hiếm thay vì số hàng. Với phase groups gộp, kiểm điều kiện mỗi group và công bố support/recall theo các phase cấu thành. Tránh gán `service_stop` hay nhóm ít mẫu vào lớp khác chỉ để đủ class.

Một **attack phase** mô tả thời đoạn của kịch bản. Một **attack category** mô tả loại hành vi được xác minh. Một **alert type** là rule hay signature của sensor. Mỗi output nên giữ ba khái niệm riêng. `outside_window` là tập nền chưa xác minh, có thể phục vụ thống kê và thử độ ổn định trên background. `unsupported` là trạng thái input. `unknown` là trạng thái abstention dự đoán. Giữ raw phase và chất lượng nhãn trong metadata đánh giá.

## 15. Proposed Feature Contract

| Nhóm | Field canonical và quy tắc |
| --- | --- |
| Envelope và version | `schema_version`, `producer`, `collector`, `producer_version`, `ruleset_version`, `source_kind`, `alert_id`, `dedup_key`. AIT flat và local flat là adapter đầu tiên. Search hit chỉ unwrap `_source` khi envelope được xác nhận. Một hàng mỗi alert canonical, có lineage cho copy. |
| Clock | `event_time_utc`, `observed_at_utc`, `availability_time_utc`, `clock_origin`, `clock_resolution`, `arrival_seq`. Online lấy observed tại boundary có kiểm chứng. Offline có clock gốc và mô phỏng arrival riêng. Mọi timestamp UTC với parser theo producer. Không map `@timestamp` thành arrival thật nếu thiếu bằng chứng. |
| Context-only | `source_kind`, `protocol` enum normalize uppercase, `dst_port_bucket` từ int hợp lệ, `app_proto`, `http_method`, `http_status_family`, `has_network_tuple`, `has_http`, `has_dns`, `decoder_family` nếu chứng minh parity. Ports ý nghĩa network endpoint, thiếu giữ null. Method/status dùng allowlist/định dạng có kiểm chứng. Single-record output nên có cohort native và EVE, fast-only fallback hoặc Unsupported cấu trúc. |
| Rule-aware | Cùng context, thêm `rule_id` namespaced, `rule_level`, `rule_group_family`, `suricata_signature_id` namespaced, `suricata_severity`, tùy chọn MITRE phiên bản hóa. `rule.firedtimes` phụ thuộc lifecycle của analysisd, giữ làm context cho đến khi parity và reset semantics rõ. |
| Behavioral | Giữ deque riêng theo sensor/site và key host/observer hoặc network endpoints được phép, chỉ lưu identifier phục vụ state. Dùng count 60s/300s, distinct count của event families, repeat count theo alert type ở nhánh rule-aware, tỷ lệ burst, `time_since_previous`, số endpoint phân biệt. `auth_failure_count` chỉ bật ở nguồn có chỉ dấu failure rõ, dùng decoder/rule map đã kiểm. Audit có auth proxy nhưng chưa xác minh parser thất bại đăng nhập dùng chung. |
| Missing và status | `null` cho thiếu, `UNKNOWN_CATEGORY` cho enum ngoài vocabulary, `not_applicable` cho trường không có ý nghĩa ở subtype, và `unsupported` khi adapter/clock tối thiểu hoặc shape không hợp lệ. Các hợp đồng theo cohort chỉ dùng field thực sự có đủ coverage. |
| Output | `model_version`, `feature_contract_version`, `taxonomy_version`, `predicted_phase_group`, `phase_scores`, `confidence_status`, `score_status`, `reason`, `dedup_key`, `correlation_id`. Risk và priority là kết quả policy riêng kết hợp severity, freshness và correlation, thêm asset criticality khi có nguồn đã xác minh. Phase score là xác suất trên target yếu sau calibration, nếu đủ support. |

History online dùng cửa sổ `[availability_time − W, availability_time)` và arrival sequence để xử lý đồng timestamp. Nếu dùng event time, điều kiện bổ sung là record đã xuất hiện trước record hiện tại. Cần watermark và late-event policy nhất quán trong replay. State TTL ≥ cửa sổ dài nhất, giới hạn số key, có cờ cold-start/eviction. Tính feature rồi thêm record hiện tại vào state. Event correlation dùng khóa observer/endpoint và thời gian đã normalize, có dedup, truy vết provenance, có TTL. IP hoặc asset identity nằm trong metadata nội bộ.

## 16. Pipeline Migration Plan

| Thành phần | Quyết định | Thay đổi tối thiểu và bằng chứng từ source |
| --- | --- | --- |
| Dataset Registry | MODIFY | Giữ `datasets.register_loader` và config-driven lookup, đổi active profile sang AIT. Thêm verify manifest 16 file, labels hash, dialect, scenario và role từ split. `ml/src/siem_ml/datasets.py::verify` hiện giả định role train/test dạng file. |
| Dataset Adapter | REPLACE | Loader active chuyển từ `load_unsw` và array đọc CSV sang stream JSONL, parser clock/source, interval join và sampled batch. Giữ lineage và source file hash. UNSW archive/report giữ nguyên ở chế độ lịch sử. |
| Feature Registry và Contract | MODIFY | Tái dùng `features.Contract`, registry transform/version và snapshot. Thêm alert adapter theo source, nullable policy/cohort và stateful feature ở lớp riêng. `project_eve_flow` là đường flow trước đây. |
| Preprocessing | MODIFY | Tái dùng phương thức sparse encoding/scaling khi phù hợp. Train-only category vocab, missing/unknown, cohort flags, keep order, parity với online. Kiểm dtype cast/densification. |
| Model Factory | REUSE | `estimators.make_estimator` và factory logistic/rf với CPU limit. Gỡ profile-specific required set ở `training.settings`. |
| Grouped Splitting | REPLACE chính sách | `splitting.grouped_split` hiện group theo feature fingerprint qua SGKF. Split AIT theo scenario manifest. Fingerprint chỉ audit/dedup, thêm episode counts và template leakage checks. |
| Taxonomy và Evaluation | MODIFY | `common.CLASSES`, `evaluation.IDS`, `slices` và attack score đang gắn với UNSW/Normal. Inject taxonomy từ artifact, có class support/NA, scenario metrics, calibration/abstention, bỏ ngữ nghĩa binary từ xác suất lớp số 0. |
| Training và Benchmark | MODIFY | Giữ dry-run, gate thực thi riêng, resource sampler và khóa holdout. Phần orchestration AIT đọc scenario/episode, sample train rồi fit khi được yêu cầu ở giai đoạn sau. |
| Artifact Registry và Versioning | MODIFY | Tái dùng SHA, publish bất biến và promote/rollback atomic từ `artifacts.py`. Validator hiện kiểm `CLASSES`. Thay bằng taxonomy hợp đồng đi cùng bundle, pin data/split/feature/clock/label policy. |
| Retraining | MODIFY | Tạo run bất biến từ manifest và gate coverage/shift/quality, chỉ chạy với nhãn và tập đánh giá có provenance. Log model/contract/schema versions và bằng chứng validation. Promote sau shadow eval, rollback qua pin previous bundle. |
| Inference Interface | MODIFY | `prediction.predict_records/predict_file` hiện offline batch 1–512, dùng `1 − p(Normal)`. Giữ bounded batch và status, thêm canonical adapter + history, thêm phase score và abstain/unsupported. |
| UNSW active defaults | DEPRECATE | Bỏ khỏi active config, giữ dữ liệu, các metrics lịch sử và báo cáo. Một đường training active cho AIT sau migration. |

## 17. Training Recommendation

1. Trước hết triển khai dry-run adapter/contract và benchmark mục tiêu **weakly supervised phase prediction**, chỉ dùng Wazuh native/Suricata đã định nguồn. Dùng AMiner cho audit và kiểm tra nguồn nếu cần. Song song, khảo sát nhánh supervised trên alert dương có annotation upstream và thứ tự đã kiểm. Việc đánh giá attack-category trên luồng alert đầy đủ cần nhãn local độc lập và verified negatives hoặc thiết kế positive–unlabeled có đối chứng.
2. Giữ toàn bộ hỗ trợ episode và scenario nhỏ. Dùng seeded sampling trong train theo scenario → phase → episode → source/type/time. Chặn một template chi phối gradient. Ưu tiên giữ tail và giới hạn mẫu lặp sau khi gộp copy EVE/fast. Kiểm sample weights theo episode. Giữ validation/test nguyên và báo thêm view canonical.
3. Dummy prior và rule-only Logistic Regression là baseline. Logistic Regression L2 với CSR và class/episode weights là ứng viên đầu. So sánh Random Forest nông trên tập feature context/behavior gọn. XGBoost là ứng viên có điều kiện khi pilot xác nhận memory/dtype và validation. Phiên bản môi trường kiểm toán chưa có dependency đó.
4. Báo macro-F1, balanced accuracy, precision/recall/F1 từng phase group, confusion matrix, log loss/Brier và calibration theo support, kết quả theo scenario và episode, bootstrap theo scenario/episode với cảnh báo n nhỏ. Chấm top-k/coverage–risk khi abstain, tách unseen vocabulary. Đo RAM, artifact size, throughput, p50/p95 và cold start. Đo FPR/PR-AUC cho benign/attack thật chỉ trên bộ event-level phù hợp.
5. Online triển khai shadow scoring trên bản copy hoặc read-only feed alert, ghi kết quả ra index riêng để Dashboard nối theo alert ID/provenance. Track volume, unsupported/unknown, decoder/rule drift, phase score, latency và dedup. Sử dụng confidence đã hiệu chuẩn theo benchmark yếu, có explicit abstain. Chỉ quảng bá risk/priority sau review policy và xác minh local. Mở rộng sang event correlation và supervised categories khi có annotation, nhiều scenario mới và coverage native/EVE cân bằng.

## 18. Blockers and Limitations

- Archive upstream bổ sung annotation dương mức alert. Cần ghim lineage của phép ghép và kiểm nguồn nhãn để nâng chất lượng từng lớp. Đánh giá tổng quát attack categories và benign trên Wazuh local cần bộ annotation SOC độc lập.
- Replay/ingest clock chính xác, upstream package/rule versions, producer builds, search hit/mapping Wazuh Indexer và field parity trên live chưa xác minh. Raw local chỉ chứng minh schema/coverage của captures hiện có.
- Một số phase có rất ít episode hoặc không có support. Bucket mơ hồ hoặc thiếu clock sẽ nằm ngoài training positive. Các taxonomy gộp là nhóm phase diagnostic, cần đánh giá từng phase constituent để thấy lớp dễ áp đảo.
- Fingerprint và proxy auth/HTTP/DNS/SSH có giới hạn do scope và parser. Record canonical có thể chưa biểu diễn một incident. Các tín hiệu này không chứng minh duplicate vật lý hoặc nhãn tấn công.
- Các xấp xỉ cardinality, RAM/artifact budget và lựa chọn threshold là dự toán hoặc đề xuất. Một phân tích offline cần dữ liệu có thời điểm đến đáng tin để kiểm tra hành vi history online.

## 19. Decision

**CONDITIONAL GO** cho AIT-ADS làm ứng viên public duy nhất, ưu tiên benchmark phân loại nhóm phase theo nhãn thời gian với split scenario và local compatibility/shadow replay. Điều kiện trước khi huấn luyện là chốt manifest, parser/clock policy, quality gates cho duplicate/source, taxonomy đủ support và versioned contract. **NO-GO** cho công bố accuracy/F1 trên Wazuh local, attack-category classifier xác minh cấp event hoặc triển khai production hiện thời. Không có model, fit, inference score hay metric huấn luyện trong audit.

## Tái lập và kiểm tra

Từ root repository, dùng Python hiện có trong `.venv`. JSON chi tiết có thể tạo lại ở thư mục tạm.

```bash
PYTHONHASHSEED=0 OPENBLAS_NUM_THREADS=1 /usr/bin/time -v \
  .venv/bin/python -B audit_tools/ait_ads_audit.py > /tmp/ait-ads-evidence.json
PYTHONHASHSEED=0 OPENBLAS_NUM_THREADS=1 /usr/bin/time -v \
  .venv/bin/python -B audit_tools/ait_ads_audit.py --suricata-recheck > /tmp/ait-ads-suricata-recheck.json
OPENBLAS_NUM_THREADS=1 /usr/bin/time -v \
  .venv/bin/python -B audit_tools/ait_ads_audit.py --suricata-joins > /tmp/ait-ads-suricata-joins.json
PYTHONHASHSEED=0 OPENBLAS_NUM_THREADS=1 /usr/bin/time -v \
  .venv/bin/python -B audit_tools/ait_ads_parity.py --containers > /tmp/ait-ads-parity.json
OPENBLAS_NUM_THREADS=1 .venv/bin/python -B audit_tools/ait_ads_parity.py --clock-probe
```

Phương pháp audit stream từng file, profile schema với thống kê online và dùng fingerprint cố định trên đĩa tạm để sort/đếm duplicate. Chính sách phân loại nguồn dựa trên EVE alert hoặc log path Suricata fast, các nguồn còn lại trong corpus Wazuh được ghi là native. Đối chiếu Zenodo trình bày cả hai quy ước. Archive dẫn xuất upstream có thể kiểm lại bằng hai lệnh sau khi lấy file 3,43 MB từ nguồn ghim ở mục 3.

```bash
OPENBLAS_NUM_THREADS=1 .venv/bin/python -B audit_tools/ait_ads_upstream_labels.py /tmp/ait-ads-official-summary.zip
OPENBLAS_NUM_THREADS=1 .venv/bin/python -B audit_tools/ait_ads_upstream_labels.py /tmp/ait-ads-official-summary.zip --archive-keys
```

Mọi quan sát ngoài window được giữ riêng. Mã upstream được đọc ở commit `ce927ddaeaa674f6909e1de676fa7dc293e393bd`. Các script replay/label upstream chỉ dùng làm tham chiếu.

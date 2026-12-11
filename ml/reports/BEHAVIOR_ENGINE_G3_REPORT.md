# Bàn giao Behavioral AI — G3 smoke training

G3 đã chạy hai lần và tái lập bit-for-bit theo SHA-256 của vector mẫu và điểm. Cả 61 test đều pass. G3 chưa đạt toàn bộ tiêu chí vì `tcp` chiếm 49,23% mẫu train và lần tái lập vượt 5 phút.

## Phạm vi

Ba biến thể Isolation Forest học không giám sát trên `russellmitchell` và `shaw`. Mỗi scenario có một Behavioral Engine riêng, xử lý toàn bộ cảnh báo Wazuh hợp lệ theo thứ tự đến, dedup trước khi cập nhật lịch sử, rồi mới lấy mẫu. `wardbeck` (train) là quần thể calibration phân tầng và chấm smoke. Calibration trên cùng scenario với chấm điểm chỉ phục vụ kiểm tra kỹ thuật.

Isolation Forest dùng 200 cây, tối đa 256 mẫu/cây, `contamination="auto"`, seed 1729, một luồng. Mức rule chỉ đi vào severity và làn bắt buộc, độc lập với vector đưa vào mô hình. Cấu hình C lấy điểm từ mô hình, còn chính sách xếp làn bắt buộc áp dụng chung cho A/B/C/D.

## Tệp, lớp và hàm mới

| Tệp | Lớp / hàm | Mục đích |
| --- | --- | --- |
| `behavior/sampling.py` | `StratifiedReservoir` | Reservoir theo scenario, trạng thái host, hướng, family và giờ UTC. Mỗi tầng tối đa 20, seed theo hash tầng. Nếu cắt giới hạn tổng 40.000, luân phiên theo scenario rồi theo tầng. |
| `behavior/model.py` | `fit_behavior`, `raw_anomaly`, `SingleAlertScorer`, `fit_normal_only_control` | Kiểm tra schema và giá trị phân loại, fit IF với DictVectorizer float32, chấm bằng điểm âm của `score_samples`. Đường chấm từng alert duyệt trực tiếp cây đã fit và được đối chiếu với sklearn trên mẫu calibration. Control riêng chỉ fit các alert ngoài cửa sổ. |
| `behavior/calibration.py` | `AnomalyScale` | Ánh xạ mid-rank sang 0–100, lưu population/split/smoke flag và từ chối split test. |
| `behavior/heuristic.py` | `behavior_heuristic` | Điểm B là max các thành phần cố định, kèm tối đa ba lý do có bằng chứng. |
| `behavior/correlate.py` | `OnlineCampaignizer` | Gom nhóm theo cặp peer/host và family, gap 1.800 giây, TTL 3.600 giây, tối đa 65.536 khóa hoạt động, hỗ trợ snapshot/restore. |
| `behavior/fusion.py` | `noisy_or`, `rank_fusion`, `CriticalLane` | Fusion cố định, gom làn bắt buộc vào workload. RRF dùng k=60, đồng hạng lấy hạng trung bình. Noisy-OR là công thức gộp điểm. |
| `smoke_g3.py` | `run`, `replay`, `sample_rows`, `calibrate`, `score_rows`, `campaign_scores`, `describe` | CLI Wazuh-only, kiểm tra split/runtime, ghi bundle và SHA-256, ghi điểm SQLite, khóa điểm chính trước bước đọc nhãn và xuất báo cáo. |
| `ml/tests_v2/test_behavior_g3.py` | `BehaviorG3Tests` | Bảy test cho giới hạn flood và seed, hợp đồng input, calibration, heuristic, campaign, fusion/workload và tính độc lập của engine. |

Các module trên thuộc `ml/src/siem_ml_v2/`. Mỗi lần chạy lưu bốn bundle `model.joblib`, `scores.sqlite`, `g3_smoke.json` và `g3_smoke.md` vào thư mục riêng. Trong SQLite, `arrival_seq` nối `alerts` với `anomaly_scores`, `priorities` và `alert_phases`. Bảng `campaigns` lưu số thành viên, thời điểm đầu/cuối và làn review. Điểm campaign là max thành viên. Với RRF, điểm được tính trên các cực đại của campaign rồi dùng chung cho thành viên của campaign đó.

## Test

Chạy `PYTHONPATH=ml/src:ml/tests_v2 ~/.cache/ait-v2-runtime-20261209-001/bin/python -B -m unittest discover -s ml/tests_v2`. Cả 54 test cũ và 7 test mới đều pass.

```text
..........................
----------------------------------------------------------------------
Ran 61 tests in 8.012s

OK
```

## Lấy mẫu

Fit chính giữ **12.097 / 83.903** cảnh báo ở **912 tầng**. `russellmitchell` giữ 5.324 / 32.209 và `shaw` giữ 6.773 / 51.694. Calibration dùng **7.400 / 63.574** cảnh báo ở **584 tầng**, có metadata `wardbeck_stratified_sample`, `split="train"` và `smoke_only=True`. Đối chứng giữ **11.854 / 69.821** cảnh báo đủ điều kiện ngoài cửa sổ của hai scenario fit, ở **890 tầng**.

| Family | Russellmitchell trước → sau | Shaw trước → sau | Tổng trước → sau | Tỷ trọng trước → sau |
| --- | --- | --- | --- | --- |
| `audit` | 24 → 24 | 4 → 4 | 28 → 28 | 0,03% → 0,23% |
| `auth` | 14.598 → 1.228 | 28.579 → 2.016 | 43.177 → 3.244 | 51,46% → 26,82% |
| `dns` | 18 → 18 | 114 → 105 | 132 → 123 | 0,16% → 1,02% |
| `http` | 356 → 321 | 520 → 452 | 876 → 773 | 1,04% → 6,39% |
| `other` | 683 → 683 | 1.154 → 1.154 | 1.837 → 1.837 | 2,19% → 15,19% |
| `pam` | 10 → 10 | 6 → 6 | 16 → 16 | 0,02% → 0,13% |
| `ssh` | 10 → 10 | 1 → 1 | 11 → 11 | 0,01% → 0,09% |
| `sudo` | 2 → 2 | 2 → 2 | 4 → 4 | 0,00% → 0,03% |
| `system` | 0 → 0 | 1 → 1 | 1 → 1 | 0,00% → 0,01% |
| `tcp` | 8.812 → 3.008 | 16.058 → 2.947 | 24.870 → 5.955 | 29,64% → 49,23% |
| `web` | 7.696 → 20 | 5.255 → 85 | 12.951 → 105 | 15,44% → 0,87% |

`web` giảm từ 15,44% xuống 0,87%. Family là thuộc tính kỹ thuật của cảnh báo. `tcp` xuất hiện ở ít nhất 298 tầng, vì mỗi tầng chứa tối đa 20 mẫu và có 5.955 mẫu `tcp` sau lấy mẫu. Tỷ trọng `tcp` là 49,23% trong mẫu fit và 54,49% trong mẫu calibration smoke. Cap tổng 40.000 không kích hoạt. Đề xuất cho vòng được duyệt sau là thử thêm cap cấp family hoặc quota phân bổ theo family trên dữ liệu train, khóa trước quy tắc và kiểm tra độ mất đại diện ở các tầng hiếm.

## Tài nguyên lần chạy 001

| Scenario | Cảnh báo | Loại do dedup | Giây | Cảnh báo/giây |
| --- | --- | --- | --- | --- |
| russellmitchell | 32.209 | 93 | 7,16 | 4.501,55 |
| shaw | 51.694 | 137 | 12,87 | 4.016,28 |
| wardbeck | 63.574 | 120 | 17,86 | 3.559,48 |

Vòng chấm từng alert và ghi lô điểm chính đạt **1.894,65 cảnh báo/giây**. Latency mỗi alert gồm engine, tạo vector, heuristic, gán campaign và tính điểm của ba model chính cùng noisy-OR. Thời gian toàn lần chạy tính cả SQLite, RRF toàn quần thể, đối chứng và kiểm tra artifact, đến trước khi xuất hai bản tóm tắt JSON/Markdown.

| Giai đoạn | Giây |
| --- | --- |
| `verify_wazuh` | 1,008 |
| `replay_russellmitchell` | 7,155 |
| `replay_shaw` | 12,871 |
| `sample_fit` | 0,097 |
| `fit_basic` | 0,507 |
| `fit_basic+ext` | 0,663 |
| `fit_basic+ext+conf` | 0,695 |
| `replay_wardbeck` | 17,860 |
| `sample_calibration` | 0,071 |
| `calibrate_basic` | 1,425 |
| `calibrate_basic+ext` | 1,480 |
| `calibrate_basic+ext+conf` | 1,340 |
| `score_and_rank_main` | 86,366 |
| `descriptive_control_sample_fit` | 1,136 |
| `descriptive_control_calibrate_score` | 50,156 |
| `describe_and_verify` | 44,176 |

| Latency mỗi alert | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Milligiây | 0,376 | 0,602 | 0,897 |

## Tiêu chí G3 và tái lập

Hai lần chạy cùng seed 1729 ghi vào `ml/artifacts/v2/g3-smoke-001` và `ml/artifacts/v2/g3-smoke-002`. Runtime thực tế là Python 3.12.3, NumPy 2.2.6, SciPy 1.15.3, scikit-learn 1.6.1, joblib 1.4.2 và threadpoolctl 3.6.0.

| Tiêu chí | Kết quả | Số đo |
| --- | --- | --- |
| Toàn bộ test pass | Đạt | 61/61, 8,012 giây. |
| Đủ trường và mọi điểm hữu hạn | Đạt | Cả hai lần có 63.574 alert, 254.296 dòng anomaly, 1.271.480 dòng priority. Severity, anomaly, behavior và priority nằm trong [0; 100]. |
| Tỷ trọng mỗi family train ≤40% | **Không đạt** | `tcp` có 5.955 / 12.097 mẫu (49,23%) ở cả hai lần. |
| RSS đỉnh <1 GiB | Đạt | 504,92 MiB (001) và 505,15 MiB (002). |
| Tổng thời gian <5 phút | **Đạt ở 001, không đạt ở 002** | 227,62 giây (001) và 570,16 giây (002). |
| Latency p95 <5 ms | Đạt | 0,602 ms (001) và 1,385 ms (002). Lần 002 có p50 0,542 ms và p99 2,620 ms. |
| Vector mẫu và điểm tái lập | Đạt | Bốn hash vector fit, bốn hash vector calibration, hash điểm chính và hash điểm tổng giống nhau. SHA-256 của cả bốn bundle cũng trùng. |

Phần `score_and_rank_main` tăng từ 86,37 lên 187,37 giây. Phần chấm đối chứng tăng từ 50,16 lên 179,78 giây, và phần mô tả/kiểm tra tăng từ 44,18 lên 145,66 giây. Khi theo dõi lần 002, tiến trình có lúc chờ `p9_client_rpc` với `scores.sqlite` mở trên `/mnt/d`. Đề xuất đo riêng I/O và thử ghi SQLite vào filesystem Linux của WSL trước khi sao chép tệp đã commit về thư mục artifact.

| Dữ liệu | SHA-256 chung của hai lần |
| --- | --- |
| Vector mẫu `basic` | `4b49076a1bbfdbcbec04a8faa2d69fc9b0cf03db391ffd8f3a4a7bb7f059d5eb` |
| Vector mẫu `basic+ext` | `f034b6625d5d3936b6364ad463bf84c62fc694e50b745b4ec41c794f59eda889` |
| Vector mẫu `basic+ext+conf` | `2e803d4bee72e29b4840a301436d215be2fe6e0fdc9ff999394fbd949035ff17` |
| Vector mẫu `control_normal_only` | `633232bd5dfa9432fd5a20249187e8591280c4dd74b43df6fdc35b83e477de1a` |
| Điểm chính đã khóa trước khi đọc nhãn | `6c0d96c31dcdda5d6d51c70e672f0e6beab61162b6ceccf08ee37ea0f073b4ad` |
| Toàn bộ điểm, gồm đối chứng | `03b30aff435c47c404ecf553204c698f52fb58703b7117b74b989ea635265de1` |

Các hash điểm băm dòng SQLite theo thứ tự chuẩn, bỏ bảng phase. Hash tệp SQLite và model của từng lần nằm trong `g3_smoke.json`. Sai số tuyệt đối lớn nhất khi đối chiếu scorer từng alert với sklearn trên quần thể calibration ở cả bốn biến thể là 1.110e-16.

Kiểm tra độc lập cả hai SQLite xác nhận integrity, khóa ngoại, số dòng và miền điểm. Đối chiếu lại điểm max của 4.509 campaign và tính lại Recall@K cùng Workload@Coverage từ các bảng điểm và phase cho đủ 20 tổ hợp.

## A/B/C/D trên wardbeck — descriptive only

Descriptive only. Các số sau phục vụ mô tả, không dùng để chọn feature, tham số, trọng số hay fusion. Đánh giá chính thức ở `ait-dev-005` (dev) và run lab (holdout).

Coverage SIEM **9/10 phase (90%)**. `service_stop` không có alert Wazuh hợp lệ trong cửa sổ. Mỗi hàng dùng cùng **4.509 campaign**, với **0 campaign critical**. Do đó workload thực tế tại K ở lần chạy này lần lượt là 10, 20, 50, 100 campaign. Khi có campaign critical, lane được xếp trước và tính vào tổng số review, kể cả khi số bắt buộc vượt K. Test fixture đã kiểm tra trường hợp đó.

| Cấu hình | Fusion | Biến thể | Recall @10 / 20 / 50 / 100 | Workload @50% / 80% / 100% |
| --- | --- | --- | --- | --- |
| A | `noisy_or` | — | 33,3% / 33,3% / 33,3% / 77,8% | 63 / 1.654 / 4.012 |
| A | `rank_fusion` | — | 33,3% / 33,3% / 33,3% / 77,8% | 63 / 1.654 / 4.012 |
| B | `noisy_or` | — | 0,0% / 0,0% / 0,0% / 0,0% | 1.040 / 1.059 / 1.067 |
| B | `rank_fusion` | — | 33,3% / 33,3% / 77,8% / 77,8% | 27 / 562 / 1.119 |
| C | `noisy_or` | `basic` | 33,3% / 33,3% / 44,4% / 44,4% | 841 / 2.557 / 3.693 |
| C | `noisy_or` | `basic+ext` | 33,3% / 44,4% / 44,4% / 44,4% | 586 / 2.583 / 3.029 |
| C | `noisy_or` | `basic+ext+conf` | 33,3% / 33,3% / 44,4% / 44,4% | 1.130 / 3.583 / 3.760 |
| C | `noisy_or` | `control_normal_only` | 33,3% / 44,4% / 44,4% / 44,4% | 1.163 / 2.875 / 3.184 |
| C | `rank_fusion` | `basic` | 33,3% / 33,3% / 44,4% / 44,4% | 841 / 2.557 / 3.693 |
| C | `rank_fusion` | `basic+ext` | 33,3% / 44,4% / 44,4% / 44,4% | 586 / 2.583 / 3.029 |
| C | `rank_fusion` | `basic+ext+conf` | 33,3% / 33,3% / 44,4% / 44,4% | 1.130 / 3.583 / 3.760 |
| C | `rank_fusion` | `control_normal_only` | 33,3% / 44,4% / 44,4% / 44,4% | 1.163 / 2.875 / 3.184 |
| D | `noisy_or` | `basic` | 33,3% / 33,3% / 44,4% / 44,4% | 841 / 2.557 / 3.693 |
| D | `noisy_or` | `basic+ext` | 33,3% / 44,4% / 44,4% / 44,4% | 589 / 2.583 / 3.030 |
| D | `noisy_or` | `basic+ext+conf` | 33,3% / 33,3% / 44,4% / 44,4% | 1.132 / 3.584 / 3.761 |
| D | `noisy_or` | `control_normal_only` | 33,3% / 44,4% / 44,4% / 44,4% | 1.172 / 2.876 / 3.184 |
| D | `rank_fusion` | `basic` | 33,3% / 44,4% / 44,4% / 77,8% | 100 / 2.560 / 3.693 |
| D | `rank_fusion` | `basic+ext` | 33,3% / 44,4% / 44,4% / 77,8% | 98 / 2.588 / 3.032 |
| D | `rank_fusion` | `basic+ext+conf` | 33,3% / 44,4% / 44,4% / 44,4% | 105 / 3.588 / 3.764 |
| D | `rank_fusion` | `control_normal_only` | 33,3% / 44,4% / 44,4% / 44,4% | 103 / 2.878 / 3.186 |

- Dùng noisy-OR, B có Recall@100 bằng 0%, D đạt 44,4% với cả ba bộ đặc trưng chính. B đạt đủ 9 phase sau 1.067 campaign, sớm hơn D (3.030–3.761 campaign).
- Dùng RRF, B đạt 77,8% ở K=50. D đạt 44,4% ở K=50 với cả ba bộ đặc trưng. Ở K=100, D với `basic` hoặc `basic+ext` đạt 77,8%, cùng số đo với B. So sánh D và B thay đổi theo ngân sách và fusion.
- Trong C, cả ba biến thể đều đạt 44,4% tại K=100. Workload@Coverage 50% lần lượt là 841, 586 và 1.130. Thêm confidence cho `basic+ext` làm chỉ số này tăng trong lần smoke. Các phép so sánh giữ chung tập campaign và dùng phase có alert làm mẫu số.
- `control_normal_only` là đối chứng duy nhất dùng cửa sổ khi chọn cohort fit. Điểm chính được commit và băm trước đó. Cảnh báo ngoài cửa sổ có thể chứa hành vi chưa được gắn nhãn. Control dùng đặc trưng từ cùng replay nhân quả; lịch sử của engine vẫn chứa các alert trong cửa sổ.

## Ghi chú G2

Tiêu chí `host_zc5` chỉ tính trên cảnh báo **ngoài cửa sổ** theo phạm vi G3 đã làm rõ. Replay `shaw` xác nhận **100/45.933 = 0,22%**, đạt ngưỡng 5%. Trên toàn bộ alert, 5.165 chạm trần, gồm 4.459/4.459 ở `dirb`, 606/729 ở `wpscan` và 100 ngoài cửa sổ. Hai phase góp 98,06% số alert chạm trần. `Z_CLIP = 20`.

## Giới hạn và phần còn lại

- `wardbeck` nằm trong split train, được dùng cả cho calibration smoke và số đo mô tả. Giai đoạn dev dự kiến calibrate trên `harrison` trong `ait-dev-005` sau khi được duyệt.
- Cửa sổ phase có độ phủ SIEM khác nhau. Recall tính ở cấp phase quan sát được và dựa trên tối đa một campaign đã review có alert trong phase. Các số đo hiện tại chưa kiểm tra tổng quát hóa mạng khác.
- RRF cần thứ hạng campaign trên quần thể. Kết quả offline ở đây chưa thiết lập chính sách cập nhật thứ hạng realtime. `wardbeck` có 0 late event và 0 campaign critical nên các tình huống đó dựa vào test tổng hợp.
- **G4** cần replay realtime, kiểm tra parity, checkpoint khôi phục engine/campaignizer, outbox idempotent, rotation/truncation và ghi thử Indexer trong môi trường đã duyệt.
- **G5** cần khóa chính sách chấm/ranking, đánh giá trên run lab holdout và đo workload vận hành. Phiên này dừng ở G3.

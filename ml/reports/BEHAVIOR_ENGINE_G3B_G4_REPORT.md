# Behavioral AI — G3b và G4

## Phạm vi và quy tắc đã chốt trước khi chạy

Hai lần G3b fit trên `russellmitchell` và `shaw`, lấy quần thể calibration phân tầng và chấm smoke trên `wardbeck`. Lượt fit đối chứng có nhãn của G3 cũ không còn trong G3b. Cửa sổ phase được đọc ở bước mô tả sau khi khóa hash điểm. G4 đọc log Wazuh của `wardbeck` và đối chiếu điểm D với biến thể `basic+ext`. Đích giao nhận là FileSink và HTTP mock giới hạn ở loopback.

| Quy tắc | Hằng số và cách áp dụng |
| --- | --- |
| P1 · Heuristic | `MAX_COMPONENT = 0.95`, `NOVELTY = 0.6`, `SIGNAL_THRESHOLD = 0.5`. Ba rank giữ giá trị đến cap. Fan-out host/port có scale 5, auth fail scale 3, rarity scale 2. Chuyển count bằng `1 − exp(−x / scale)`, rồi gộp bằng `100 × (1 − tích(1 − cᵢ))`. Giá trị thiếu đóng góp 0. |
| P1 · Xếp hạng | Critical lane trước, priority giảm dần. Nếu priority C/D bằng nhau, dùng raw IF chưa làm tròn. Sau đó so số tín hiệu, severity, thời điểm đầu và campaign ID. Nội suy giữa các mid-rank của quần thể calibration, giữ nguyên tie của raw bằng nhau. |
| P2 | `FAMILY_CAP = 0.35`, `per_stratum = 20`, `cap = 40000`, `seed = 1729`. Dùng trọng số căn bậc hai của số ứng viên còn sau reservoir. Phân lại quota khi family chạm cap hoặc cạn ứng viên. Nếu tổng cũ không khả thi, chọn tổng khả thi lớn nhất. |
| P3 | SQLite làm việc trong `AIT_SCRATCH` trên Linux, mặc định `~/.cache/siem-ml-scratch`. Kiểm tra `integrity_check`, xuất bằng `VACUUM INTO`, fsync, atomic rename, ghi SHA-256 của bản xuất. |

Tỷ lệ hòa là số campaign trong top K có priority gốc bằng campaign thứ K chia cho K, bao gồm campaign thứ K. JSON cũng ghi tổng số campaign cùng priority trên toàn quần thể và cờ nhóm hòa kéo qua ranh giới. Thứ tự phá hòa giữ priority gốc để phân bố bão hòa vẫn đo được.

## Tệp và điểm vào

| Tệp | Lớp / hàm | Vai trò |
| --- | --- | --- |
| `behavior/heuristic.py` | `behavior_heuristic` | Gộp tín hiệu giới hạn, trả ba lý do và số tín hiệu. |
| `behavior/sampling.py` | `family_quotas`, `StratifiedReservoir.sample/statistics` | Cân bằng family sau reservoir và đếm tầng bị cắt. |
| `behavior/calibration.py`, `behavior/fusion.py` | `AnomalyScale.continuous_score`, `rank_key`, `boundary_ties` | Nội suy mid-rank, thứ tự phá hòa và thống kê hòa. |
| `smoke_g3.py` | `replay`, `score_rows`, `describe`, `run` | Dùng hàm tính điểm chung, khóa hash trước đọc nhãn, ghi bản SQLite đã kiểm tra. |
| `service/pipeline.py` | `behavioral_features`, `alert_policy`, `score_vector`, `score_one` | Đường tính điểm dùng chung với smoke. Realtime B/D dùng noisy-OR. RRF cần quần thể campaign hoàn chỉnh và được tính offline. |
| `service/tailer.py`, `service/dedup.py`, `service/reorder.py` | `AlertTailer`, `Deduplicator`, `ReorderBuffer` | Theo byte offset, xử lý rotation/truncation, chống trùng theo ID và sắp xếp tùy chọn theo event time. |
| `service/outbox.py`, `service/checkpoint.py`, `service/storage.py` | `Outbox`, `encode/decode/publish`, `export_database` | WAL, snapshot có version/checksum, giao nhận theo item, xuất nguyên tử. |
| `service/indexer.py`, `service/main.py` | `IndexerWriter`, `FileSink`, `Service.step`, `run` | Bulk NDJSON, materialize JSONL theo ID, vòng phục vụ và đóng lô khi nhận tín hiệu. |
| `service/replay.py`, `service/templates/` | `drive`, `BulkMock`, `reference`, hai mapping JSON | Driver lỗi có seed, mô phỏng Indexer và schema index. |
| `ml/tests_v2/test_behavior_g3.py`, `ml/tests_v2/test_service_g4.py` | G3 cũ, 10 test G4 mới | Cập nhật hợp đồng heuristic, kiểm tra quota, ordering, phục hồi, parity, Bulk và credential. |

Các module trên thuộc `ml/src/siem_ml_v2/`.

## Kiến trúc và thứ tự commit G4

1. Tailer đọc JSONL có newline, giữ byte offset ở dòng dở, đọc hết inode cũ khi rotate và đánh dấu truncation khi offset hoặc phần cuối đã đọc mất hiệu lực. Dòng hỏng/quá dài đi vào bộ đếm.
2. Reorder mặc định 0 giây. Với 2/5 giây, watermark là thời gian sự kiện lớn nhất trừ độ trễ cấu hình; hạn chờ wall clock xả buffer khi input dừng. Engine vẫn dùng clock đơn điệu và đánh dấu late.
3. Dedup theo Wazuh ID hoặc hash canonical, TTL 24 giờ, cap một triệu khóa. Tính alert và cập nhật campaign. Alert dùng external ID ổn định; bản cập nhật incident có khóa outbox theo campaign và version số thành viên, gửi upsert với external ID cố định.
4. Ghi batch metadata, offset, checkpoint có checksum và outbox trong **cùng transaction WAL**. Snapshot đầy đủ mỗi 16 batch, xen giữa là nhật ký canonical để tái dựng trạng thái tới đúng offset đã commit. Mirror checkpoint đầy đủ dùng temp/fsync/rename; SQLite là nguồn khôi phục chính. Khi restart, đọc chuỗi checkpoint hợp lệ, tái dựng engine/dedup/campaign trong bộ nhớ rồi đọc tiếp từ offset đã lưu. Bản outbox đã commit giữ nguyên ID.
5. Sau commit mới giao cho sink. Bulk cập nhật từng trạng thái 2xx/429/5xx/4xx, thứ tự gửi chặn version incident mới nếu version cũ còn pending. FileSink xuất tài liệu mới nhất của mỗi external ID. `SIGINT`/`SIGTERM` hoàn tất lô đang chạy, xả reorder và checkpoint. `SIGKILL` được phục hồi bằng ledger WAL.

Mốc latency được đo bằng monotonic clock. `read→outbox` tính đến commit SQLite. `outbox→sent` tính đến ACK của sink và bao gồm chờ retry. Với FileSink, ACK là giao nhận vào ledger cục bộ, bản JSONL materialize theo lượt xuất nguyên tử.

Trong lượt chẩn đoán ban đầu, snapshot đầy đủ mỗi batch có p95 `read→outbox` khoảng 280 ms sau 22.016 alert. Với cơ chế full + delta trong lượt chính, baseline có p95 412,5 ms trên 3.984 alert thuộc batch full và 76,2 ms trên 59.590 alert thuộc batch delta. Vì nhóm delta cũng vượt 50 ms, chỉ giãn chu kỳ full là chưa đủ. Hai phần cần đo riêng ở lần tiếp theo là chi phí tính điểm trong batch và chi phí commit/serialize trên WSL.

## Test

Runtime WSL được chỉ định, 61 test cũ và 10 test mới.

```text
.........
----------------------------------------------------------------------
Ran 71 tests in 41.592s

OK
```

## G3b · Phân phối mẫu

Mẫu fit giữ **9.449 / 83.903** cảnh báo, với 912 tầng ở reservoir, 912 tầng còn mẫu và 285 tầng bị giảm số mẫu. `tcp` thay đổi từ 49,23% ở G3 sang 34,9984% ở G3b. Mẫu calibration Wardbeck có 5.181 cảnh báo.

| Family | Toàn bộ | Reservoir trước quota | Sau quota | Tỷ trọng cuối |
| --- | --- | --- | --- | --- |
| audit | 28 | 28 | 28 | 0,296% |
| auth | 43.177 | 3.244 | 3.244 | 34,332% |
| dns | 132 | 123 | 123 | 1,302% |
| http | 876 | 773 | 773 | 8,181% |
| other | 1.837 | 1.837 | 1.837 | 19,441% |
| pam | 16 | 16 | 16 | 0,169% |
| ssh | 11 | 11 | 11 | 0,116% |
| sudo | 4 | 4 | 4 | 0,042% |
| system | 1 | 1 | 1 | 0,011% |
| tcp | 24.870 | 5.955 | 3.307 | 34,998% |
| web | 12.951 | 105 | 105 | 1,111% |

## G3b · Phân phối hòa tại K

| Cấu hình | Fusion | Bộ đặc trưng | Hòa K10 / 20 / 50 / 100 | Số cùng điểm trên quần thể |
| --- | --- | --- | --- | --- |
| A | noisy_or | — | 50% / 75% / 90% / 17% | 76 / 76 / 76 / 4.426 |
| A | rank_fusion | — | 50% / 75% / 90% / 17% | 76 / 76 / 76 / 4.426 |
| B | noisy_or | — | 10% / 5% / 2% / 1% | 1 / 1 / 1 / 1 |
| B | rank_fusion | — | 10% / 5% / 2% / 1% | 1 / 1 / 1 / 1 |
| C | noisy_or | basic | 10% / 5% / 2% / 2% | 1 / 1 / 1 / 2 |
| C | noisy_or | basic+ext | 10% / 10% / 2% / 1% | 1 / 2 / 1 / 1 |
| C | noisy_or | basic+ext+conf | 10% / 5% / 4% / 1% | 1 / 1 / 2 / 1 |
| C | rank_fusion | basic | 10% / 5% / 2% / 2% | 1 / 1 / 1 / 2 |
| C | rank_fusion | basic+ext | 10% / 10% / 2% / 1% | 1 / 2 / 1 / 1 |
| C | rank_fusion | basic+ext+conf | 10% / 5% / 4% / 1% | 1 / 1 / 2 / 1 |
| D | noisy_or | basic | 10% / 5% / 2% / 1% | 1 / 1 / 1 / 2 |
| D | noisy_or | basic+ext | 10% / 5% / 2% / 1% | 1 / 1 / 1 / 1 |
| D | noisy_or | basic+ext+conf | 10% / 5% / 2% / 1% | 1 / 1 / 2 / 1 |
| D | rank_fusion | basic | 10% / 5% / 2% / 1% | 1 / 1 / 1 / 1 |
| D | rank_fusion | basic+ext | 10% / 5% / 2% / 1% | 1 / 1 / 1 / 1 |
| D | rank_fusion | basic+ext+conf | 10% / 5% / 2% / 1% | 1 / 1 / 1 / 1 |

A vẫn dùng severity nguyên nên có nhiều campaign bằng priority gốc. Khóa phụ làm thứ tự review xác định và đưa thêm bằng chứng, nhưng không đổi phân phối severity. B/C/D đạt ngưỡng trên số đo top K. Trong G3b, `repeated_anomaly_fraction` và `repeated_raw_fraction` là `1 − distinct/n`.

| Bộ đặc trưng | Anomaly trùng | Raw IF trùng |
| --- | --- | --- |
| basic | 17,61% | 17,54% |
| basic+ext | 8,76% | 8,69% |
| basic+ext+conf | 8,91% | 8,87% |

## G3b · Thời gian, tài nguyên và đối chiếu hash

| Giai đoạn (giây) | G3 001 · 9p | G3 002 · 9p | G3b 003 · scratch | G3b 004 · scratch |
| --- | --- | --- | --- | --- |
| `verify_wazuh` | 1,01 | 1,30 | 5,74 | 3,92 |
| `replay_russellmitchell` | 7,16 | 8,96 | 22,36 | 23,35 |
| `replay_shaw` | 12,87 | 14,17 | 34,90 | 35,46 |
| `sample_fit` | 0,10 | 0,10 | 0,20 | 0,23 |
| `fit_basic` | 0,51 | 0,59 | 1,13 | 1,21 |
| `fit_basic+ext` | 0,66 | 0,74 | 1,53 | 1,40 |
| `fit_basic+ext+conf` | 0,70 | 0,74 | 1,60 | 1,50 |
| `replay_wardbeck` | 17,86 | 20,80 | 49,04 | 55,02 |
| `sample_calibration` | 0,07 | 0,09 | 0,14 | 0,21 |
| `calibrate_basic` | 1,43 | 1,49 | 2,16 | 2,88 |
| `calibrate_basic+ext` | 1,48 | 1,56 | 2,40 | 3,17 |
| `calibrate_basic+ext+conf` | 1,34 | 1,73 | 2,73 | 3,23 |
| `score_and_rank_main` | 86,37 | 187,37 | 71,38 | 92,52 |
| `describe_and_verify` | 44,18 | 145,66 | 14,92 | 17,69 |
| `integrity_export_hash` | — | — | 39,70 | 40,80 |
| `descriptive_control_sample_fit` | 1,14 | 2,74 | — | — |
| `descriptive_control_calibrate_score` | 50,16 | 179,78 | — | — |
| **Tổng** | 227,62 | 570,16 | 249,95 | 282,63 |

Lần 003/004 lần lượt có RSS 490,36 / 491,03 MiB, latency p50/p95/p99 0,924 / 1,858 / 2,708 ms và 1,148 / 2,395 / 3,606 ms. Hai lần đạt ngưỡng thời gian 300 giây, RSS 1 GiB và p95 5 ms. Thời gian `integrity_export_hash` tính cả sao chép xuống đích. G3 cũ có thêm đối chứng nên tổng thời gian gồm các bước khác nhau.

**Kết luận G3b** — đạt test, kiểm tra miền điểm và integrity, tỷ trọng family, thời gian, RSS, latency và tái lập. Mốc hòa điểm **không đạt cho A**, đạt cho toàn bộ B/C/D. Giữ nguyên đặc tả severity của A để đối chiếu. Trước khi dùng ngưỡng review để chọn chính sách, có thể công bố khoảng kết quả tại nhóm hòa và dùng thứ tự phụ đã cố định trong đánh giá.

| Giá trị | SHA-256 chung 003/004 |
| --- | --- |
| Vector basic | `bd9feb7e9453de321d89683ac3cea8452ae4aa3f343498d593041ab2293ac812` |
| Vector basic+ext | `b2a09271e78bce5df305a827c5ebe158c74867ecf5e7898dc3e3bd70956c03f0` |
| Vector basic+ext+conf | `bc596a0c99c67f609a6acb5d79b2e0945157573810b1036ac6e8d46000e86bef` |
| Model basic | `04412cf632c21f9d414699fcbbafd1035f5043ab1a4a58c20b91066a1366d45e` |
| Model basic+ext | `dfe5730d4bb30ec798b0389a731d4f4fe662dbb36dbfe87999ffb98530f02e44` |
| Model basic+ext+conf | `97691787831bb9ae91021ca2e64eea35ce2ac14a80fd3a6143637193a65579c9` |
| Điểm khóa trước đọc nhãn | `38c18e78b2b238d4b7142e2cbbf1adfa45c843a76b1a509cdbfbae7db4990018` |
| SQLite đã xuất | `381c0e7f45f700ed6281e2685f3921eba8b8dc92714c7031eebc788f812d3c7b` |

Các SHA của vector calibration cũng trùng theo cả ba biến thể. G3b 003/004 đều chỉ có ba model không giám sát.

## G3 và G3b trên Wardbeck · descriptive only

Coverage là 9/10 phase có cảnh báo hợp lệ, với 4.509 campaign và 0 campaign critical ở cả hai lần. Recall lấy mẫu số là 9 phase quan sát được. Workload là số campaign đã xem, tính cả lane critical nếu có. Số liệu dùng để mô tả. Đánh giá chính thức và chọn chính sách vẫn để khi được duyệt.

| Cấu hình | Fusion | Bộ đặc trưng | Recall G3 → G3b (K10/20/50/100) | Workload G3 → G3b (@50/80/100%) |
| --- | --- | --- | --- | --- |
| A | noisy_or | — | 33,3% / 33,3% / 33,3% / 77,8% → 33,3% / 33,3% / 77,8% / 77,8% | 63 / 1.654 / 4.012 → 24 / 2.429 / 3.356 |
| A | rank_fusion | — | 33,3% / 33,3% / 33,3% / 77,8% → 33,3% / 33,3% / 77,8% / 77,8% | 63 / 1.654 / 4.012 → 24 / 2.429 / 3.356 |
| B | noisy_or | — | 0,0% / 0,0% / 0,0% / 0,0% → 33,3% / 44,4% / 55,6% / 55,6% | 1.040 / 1.059 / 1.067 → 35 / 1.449 / 3.558 |
| B | rank_fusion | — | 33,3% / 33,3% / 77,8% / 77,8% → 44,4% / 44,4% / 77,8% / 77,8% | 27 / 562 / 1.119 → 47 / 1.494 / 3.576 |
| C | noisy_or | basic | 33,3% / 33,3% / 44,4% / 44,4% → 33,3% / 33,3% / 44,4% / 44,4% | 841 / 2.557 / 3.693 → 728 / 3.416 / 4.124 |
| C | noisy_or | basic+ext | 33,3% / 44,4% / 44,4% / 44,4% → 33,3% / 33,3% / 33,3% / 44,4% | 586 / 2.583 / 3.029 → 927 / 3.643 / 3.963 |
| C | noisy_or | basic+ext+conf | 33,3% / 33,3% / 44,4% / 44,4% → 33,3% / 33,3% / 33,3% / 33,3% | 1.130 / 3.583 / 3.760 → 1.198 / 3.861 / 3.963 |
| C | rank_fusion | basic | 33,3% / 33,3% / 44,4% / 44,4% → 33,3% / 33,3% / 44,4% / 44,4% | 841 / 2.557 / 3.693 → 728 / 3.416 / 4.124 |
| C | rank_fusion | basic+ext | 33,3% / 44,4% / 44,4% / 44,4% → 33,3% / 33,3% / 33,3% / 44,4% | 586 / 2.583 / 3.029 → 927 / 3.643 / 3.963 |
| C | rank_fusion | basic+ext+conf | 33,3% / 33,3% / 44,4% / 44,4% → 33,3% / 33,3% / 33,3% / 33,3% | 1.130 / 3.583 / 3.760 → 1.198 / 3.861 / 3.963 |
| D | noisy_or | basic | 33,3% / 33,3% / 44,4% / 44,4% → 33,3% / 33,3% / 44,4% / 44,4% | 841 / 2.557 / 3.693 → 733 / 3.416 / 4.125 |
| D | noisy_or | basic+ext | 33,3% / 44,4% / 44,4% / 44,4% → 33,3% / 33,3% / 33,3% / 44,4% | 589 / 2.583 / 3.030 → 934 / 3.644 / 3.963 |
| D | noisy_or | basic+ext+conf | 33,3% / 33,3% / 44,4% / 44,4% → 33,3% / 33,3% / 33,3% / 33,3% | 1.132 / 3.584 / 3.761 → 1.209 / 3.865 / 3.965 |
| D | rank_fusion | basic | 33,3% / 44,4% / 44,4% / 77,8% → 33,3% / 44,4% / 44,4% / 44,4% | 100 / 2.560 / 3.693 → 101 / 3.419 / 4.125 |
| D | rank_fusion | basic+ext | 33,3% / 44,4% / 44,4% / 77,8% → 33,3% / 33,3% / 44,4% / 44,4% | 98 / 2.588 / 3.032 → 104 / 3.647 / 3.965 |
| D | rank_fusion | basic+ext+conf | 33,3% / 44,4% / 44,4% / 44,4% → 33,3% / 33,3% / 44,4% / 44,4% | 105 / 3.588 / 3.764 → 108 / 3.867 / 3.967 |

## G4 · Replay đầy đủ trên Wardbeck

Replay dùng `g3-smoke-003/basic+ext/model.joblib`, cấu hình D/noisy-OR, batch mặc định 48. Thư mục `ml/artifacts/v2/g4-replay-001/` có `g4_replay.json`, JSONL của các sink và ba bản SQLite đã kiểm tra integrity. Luồng gốc giữ thứ tự AIT. Hai lượt tiêm lỗi cùng dùng luồng 3.699 lần hoán vị cục bộ trong phạm vi 5 giây. Chúng được đối chiếu với lượt không gián đoạn của chính luồng đã hoán vị.

| Tiêu chí | Kết quả | Số đo |
| --- | --- | --- |
| Parity offline–realtime ở delay 0 | Đạt | 63.574/63.574 alert khớp tuyệt đối các điểm và campaign ID. Tái dựng 4.509/4.509 incident từ các bảng offline và đối chiếu bằng nhau từng trường, gồm lane, top reasons, severity và số tín hiệu. |
| Crash, rotation, truncation, duplicate | Đạt | Mỗi sink fault có 3 SIGKILL, 6 rotation, 1 truncation, 70 duplicate, 8 lần ghi dở. Có 8 dòng JSON hỏng và 8 dòng quá dài bị loại đúng. File xuất đủ 63.574 alert, không trùng external ID và cùng hash với luồng đối chiếu không gián đoạn. |
| Bulk lỗi từng item | Đạt | 888 phản hồi 429, 618 phản hồi 500 và 250 phản hồi 400. Cuối lượt có 63.324 alert và 4.509 incident ở mock, 250 mục dead-letter đều là lỗi 400 cố ý, không còn pending. Điểm của toàn bộ alert nhận được và tài liệu incident khớp đối chiếu. |
| p95 read→outbox <50 ms | **Không đạt** | 134,94 ms File gốc, 165,76 ms File lỗi và 176,33 ms Bulk mock. |
| Throughput ≥1.000 alert/s | **Không đạt** | 857,05 alert/s ở baseline, đo từ lần đọc đầu đến commit cuối. Lượt fault tính cả thời gian restart trong cùng khoảng đo. |
| RSS <1 GiB, checkpoint <50 MiB, restart <10 s | Đạt | RSS lớn nhất ghi nhận 652,92 MiB. Chuỗi checkpoint lớn nhất 507.647 byte. Restart chậm nhất 8,20 giây (SIGKILL đến ready gồm khởi động process). |

### Các chặng độ trễ

| Chặng (ms) | File gốc p50/p95/p99 | File lỗi p50/p95/p99 | Bulk mock p50/p95/p99 |
| --- | --- | --- | --- |
| read_to_score | 15,47 / 41,43 / 83,34 | 20,53 / 40,11 / 73,54 | 18,03 / 52,41 / 112,10 |
| score_to_outbox | 18,53 / 108,92 / 278,90 | 24,72 / 136,95 / 356,89 | 21,99 / 140,87 / 320,25 |
| outbox_to_sent | 2,43 / 6,29 / 12,60 | 3,02 / 9,50 / 16,52 | 9,45 / 31,28 / 337,61 |
| read_to_outbox | 33,88 / 134,94 / 296,10 | 44,58 / 165,76 / 378,48 | 41,52 / 176,33 / 350,15 |
| read_to_sent | 36,51 / 139,64 / 308,13 | 47,88 / 180,59 / 411,43 | 51,99 / 276,23 / 485,33 |

Mẫu số của hai chặng kết thúc ở `sent` là 63.324 ở Bulk mock vì 250 alert đi vào dead-letter. Các chặng khác đều có 63.574 mẫu mỗi lượt.

| Chỉ số | File gốc | File lỗi | Bulk mock |
| --- | --- | --- | --- |
| Read đầu → commit cuối (alert/giây) | 857,05 | 563,69 | 530,62 |
| Driver đến lúc service thoát (giây) | 106,29 | 148,84 | 127,37 |
| RSS đỉnh ghi nhận (MiB) | 228,67 | 541,53 | 652,92 |
| Chuỗi checkpoint lớn nhất (MiB) | 0,463 | 0,484 | 0,484 |
| SIGKILL → ready (giây) | — | 6,978 / 7,609 / 8,200 | 6,912 / 7,067 / 4,160 |
| Pending đỉnh quan sát lúc lấy mẫu | 0 | 2 | 17 |
| Integrity, xuất và SHA-256 SQLite (giây) | 28,68 | 29,42 | 18,44 |

### SHA-256 kết quả

| Kết quả ổn định | SHA-256 |
| --- | --- |
| File gốc | `100b33ce732a0a1c81c69a3e76b0d64d6223c667f8e089f66599e0b5994b5a0b` |
| File tiêm lỗi và đối chiếu luồng tương ứng | `d0645726632697b90a0f916667ed46f54f52e6f4deebe366e5091c730a52b98e` |
| HTTP mock, trừ 4xx cố ý | `18934385be16d95ab5523d03f7eedd326f42f39abd02dd396a3d79161592f8b0` |

Hash loại thời gian chạy `scored_at` và giữ dữ liệu nghiệp vụ. SHA-256 của từng SQLite được ghi riêng trong JSON. Việc kiểm tra độc lập đã đối chiếu JSONL với SHA-256, đếm ID duy nhất, kiểm tra integrity và kiểm chứng ledger ở cả ba sink. Lượt thử Bulk tổng hợp kiểm tra riêng item đã ACK không bị gửi lại khi chỉ các item 429/500 cần retry. Lượt SIGKILL có thể gửi lại khi mock đã ghi nhưng client chưa commit ACK; ID tài liệu ở sink vẫn duy nhất.

### Reorder trên luồng đã hoán vị

| Cửa sổ buffer | Alert giữ lại để chấm | Alert late | Độ trễ buffer p50 / p95 / p99 | Vector khác so với 0 giây |
| --- | ---: | ---: | ---: | ---: |
| 0 giây | 63.574 | 3.699 | 0 / 0 / 0 ms | — |
| 2 giây | 63.574 | 0 | 2.000 / 2.000 / 2.000 ms | 63.340 |
| 5 giây | 63.574 | 0 | 5.000 / 5.000 / 5.000 ms | 63.340 |

Mô phỏng chạy lại toàn bộ luồng với đồng hồ đến ảo và xử lý deadline ngay cả khi không có alert mới. Đây là độ trễ thêm của chính sách buffer, tách khỏi độ trễ I/O thực tế ở bảng trên. Cả hai cửa sổ không cần xả cưỡng bức do cap. Thứ tự đầu vào đổi làm thay đổi các bộ đếm và baseline nhân quả, nên ảnh hưởng lan sang nhiều vector về sau.

## Ví dụ tài liệu Indexer đã thay định danh

`wazuh-ai-alerts-YYYY.MM.DD` dùng Bulk `index` với external ID ổn định. Template `ml/src/siem_ml_v2/service/templates/wazuh-ai-alerts.json` đặt timestamp kiểu date, điểm kiểu double, trạng thái kiểu keyword, cờ late kiểu boolean và reason là object theo schema strict.

```json
{
  "alert_id": "alert-sample",
  "@timestamp": "2026-01-01T12:00:00Z",
  "rule_severity": 43.75,
  "anomaly_score": 60,
  "behavior_score": 72,
  "investigation_priority": 77.5,
  "config": "D",
  "campaign_id": "sample:42",
  "reasons": [{"feature": "host_rank5", "evidence": 72}],
  "history_confidence": {"host": 0.7, "src": 0.4},
  "entity_status": {"host": "known", "src": "known", "pair": "known"},
  "late": false,
  "model_version": "sha256-sample",
  "engine_version": "behavior-engine-002",
  "scored_at": "2026-01-01T12:00:00.012Z",
  "n_signals": 1,
  "lane": "ranked"
}
```

`wazuh-ai-incidents` dùng Bulk `update` với `doc_as_upsert`. Template `ml/src/siem_ml_v2/service/templates/wazuh-ai-incidents.json` đặt số thành viên kiểu long, điểm kiểu double, mốc đầu/cuối kiểu date và lane/status kiểu keyword.

```json
{
  "campaign_id": "sample:42",
  "first_seen": "2026-01-01T11:52:00Z",
  "last_seen": "2026-01-01T12:00:00Z",
  "members": 7,
  "max_priority": 81,
  "max_anomaly": 68,
  "lane": "ranked",
  "top_reasons": [{"feature": "host_rank5", "evidence": 72}],
  "status": "open",
  "n_signals": 1,
  "rule_severity": 43.75
}
```

## Giới hạn và phần việc chưa triển khai

- WAL bảo đảm atomic cho input offset, dữ liệu khôi phục và outbox trên một instance. Nếu máy mất ACK sau khi Indexer đã nhận, gửi lại vẫn dùng external ID ban đầu. Vận hành nhiều instance hoặc cluster cần khóa single-writer, namespace duy nhất và chính sách giữ/xóa ledger.
- Rotation khi service dừng cần giữ inode cũ trong các tệp xoay cạnh nguồn. Với copytruncate, byte bị hệ điều hành thu hồi trước khi service đọc không thể phục hồi từ nguồn. Kịch bản kiểm thử truncate sau khi checkpoint bắt kịp. Môi trường thật cần kiểm chứng chính sách rotation và thời gian giữ file.
- Snapshot và joblib chỉ nạp từ đường dẫn tin cậy. Các mapping chưa được áp dụng lên Indexer thật. `scored_at` thay đổi theo thời điểm chạy, được bỏ khỏi hash parity.
- Trước khi chốt cấu hình phục vụ, cần đo riêng thời gian serialize, fsync và score trên cùng một máy, sau đó thử tách delivery khỏi đường đọc→commit và thử lô nhỏ hơn. Mỗi thay đổi cần đánh giá cùng throughput và kiểm tra lại parity phục hồi.
- Chưa đóng băng chính sách trên `harrison`, chưa chạy `ait-dev-005`, chưa triển khai Indexer/Dashboard và chưa có run lab holdout. G3b/G4 chỉ dùng train.

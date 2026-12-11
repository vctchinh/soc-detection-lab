# Bàn giao service G — G7

Service dùng model và scale G đã đóng băng từ ait-dev-006. Smoke chỉ đọc luồng Wazuh của `wardbeck` (train) và dùng FileSink cùng HTTP Bulk mock trên loopback. Điểm alert và thứ tự incident khớp offline trên cả hai sink.

## Tệp và hàm

| Tệp | Điểm vào | Vai trò |
| --- | --- | --- |
| `ml/src/siem_ml_v2/ait_session_dev.py` | `score_sessions`, `g_rank_key`, `score_scenario` | Trích hàm chấm phiên và rank G để dùng chung. Runner 006 giữ luồng và cấu hình cũ. |
| `service/session_pipeline.py` | `load_session_pipeline`, `SessionPipeline.score_many/document` | Xác minh SHA selection/model/scale và metadata G trước khi đọc alert. Cập nhật phiên nhân quả, chấm lô và tạo tài liệu. |
| `service/main.py`, `service/indexer.py` | `Service`, `run`, `g_writer`, `IndexerWriter` | Nối phiên vào checkpoint/delta, health JSON và guard 4 GiB. G dùng HTTPS xác minh CA theo mặc định. Việc tắt xác minh yêu cầu cờ rõ ràng và ghi cảnh báo. |
| `service/replay.py`, `service/session_replay.py` | `drive`, `run_g`, `offline_reference`, `parity` | Replay G đối chiếu với runner offline, có rotation, truncation, SIGKILL, duplicate, out-of-order và lỗi Bulk từng item. |
| `service/templates/` | Hai index template | Bổ sung trường G và khóa mapping strict cho `ai.*`, giữ các trường D. |
| `ml/deploy/` | Saved Objects, script, config, systemd, README | Hàng đợi và biểu đồ qua Dashboard. Hai script triển khai dùng TLS/CA và cấu hình env ngoài repo. |
| `ml/tests_v2/test_service_g7.py` | 8 test | Parity cả hai sink, checkpoint, sort, band, SHA, TLS, upsert và mapping/Saved Objects. |

Các đường dẫn bắt đầu bằng `service/` thuộc `ml/src/siem_ml_v2/`. Alert giữ ID gốc. Incident upsert dùng ID campaign có namespace và suffix số đệm, ghi số thành viên tuyệt đối nên gửi lại cùng bản cập nhật không tăng số thành viên lần hai.

## Thứ hạng và band

`ai.priority_key = critical × 1.000.000 + severity_max × 1.000 + round(session_anomaly_max × 9,99)`. Severity dùng level Wazuh nguyên. Thứ tự Dashboard là giảm dần theo key và anomaly chưa làm tròn, rồi tăng theo ngày đầu tiên và ID. Ở Wardbeck, bỏ anomaly chưa làm tròn khỏi khóa sort làm đổi **3.597 vị trí** trong 4.509 incident.

Band theo thứ tự critical, high khi level ≥10, elevated khi điểm phiên ≥ p99 của điểm calibration sau ánh xạ (**98,2576** theo scale đã khóa), còn lại normal. Band dùng để hiển thị. Bundle 006 chỉ có phân phối điểm tổng, nên percentile theo từng feature chưa có nguồn để điền. Service xuất lý do rỗng với `reasons_available=false` và vẫn xuất năm đặc trưng chính. Tích hợp đã hỗ trợ tham chiếu marginal có kiểm tra SHA và provenance, nếu sau này cung cấp đúng mẫu calibration.

## Test

```text
.........
----------------------------------------------------------------------
Ran 99 tests in 56.994s

OK
```

Chạy toàn bộ suite bằng runtime pin. 91 test cũ và 8 test mới pass. Parity G4 (D) và các test runner 006 tiếp tục pass. Với model đã khóa, 20 vector tổng hợp cho điểm giống hệt từng bit giữa chấm đơn lẻ và chấm lô. Tệp Bash và Saved Objects được kiểm tra cú pháp/schema ngoại tuyến. Import trên phiên bản Wazuh đích sẽ được xác minh khi quản trị viên triển khai.

## Smoke replay — Wardbeck

Dùng batch 48, hoán vị 3.699 cặp alert trong phạm vi 5 giây. Mỗi sink chịu 3 lần SIGKILL, 6 rotation, 1 truncation, 70 dòng trùng, 8 lần ghi dở, 8 JSON lỗi và 8 dòng quá dài. Hai sink khớp thứ tự cả 4.509 incident và không thiếu alert ngoài các lỗi 400 cố ý. Bulk mock xử lý **892 lỗi 429**, **614 lỗi 500** và **250 lỗi 400**. Cuối lượt HTTP không còn pending, cả 250 dead-letter là lỗi 400 đã tiêm. Không có incident update cũ ghi đè bản mới.

| Chỉ số | FileSink | BulkMock |
| --- | --- | --- |
| Alert chấm / nhận | 63.574 / 63.574 | 63.574 / 63.324 |
| Incident khớp offline | 4.509 / 4.509 | 4.509 / 4.509 |
| Tốc độ từ read đầu → commit cuối (alert/s) | 1.710,62 | 1.367,30 |
| Tốc độ toàn lượt driver (alert/s) | 1.384,56 | 1.280,40 |
| RSS đỉnh (MiB) | 253,49 | 453,65 |
| Chuỗi checkpoint lớn nhất (byte) | 510.923 | 512.675 |
| Restart chậm nhất (s) | 2,605 | 3,208 |

| Chặng (ms) | FileSink p50 / p95 / p99 | BulkMock p50 / p95 / p99 |
| --- | --- | --- |
| read_to_score | 10,68 / 13,93 / 24,69 | 12,27 / 19,48 / 33,60 |
| score_to_outbox | 2,83 / 45,24 / 119,78 | 3,10 / 47,63 / 130,96 |
| outbox_to_sent | 1,06 / 1,91 / 5,82 | 3,65 / 7,55 / 283,60 |
| read_to_outbox | 13,69 / 58,03 / 131,93 | 15,65 / 61,93 / 148,51 |
| read_to_sent | 14,84 / 61,72 / 136,71 | 19,41 / 101,86 / 305,00 |

Các chặng tới `sent` với HTTP tính trên 63.324 alert nhận được. `read_to_outbox` p95 **58,03 ms** với FileSink, **61,93 ms** với BulkMock, còn cao hơn mốc G4 50 ms. Throughput dùng khoảng từ read đầu đến commit cuối, gồm thời gian gián đoạn do crash trong khoảng đo. Kết quả đầy đủ, SHA outbox và điểm ổn định nằm trong `ml/artifacts/v2/g7-replay-001/g7_replay.json`.

## Triển khai và giới hạn

Chi tiết cài runtime, xác minh SHA, TLS, tài khoản, file env, đường dẫn Wazuh và FileSink nằm trong [README triển khai](../deploy/README_DEPLOY.md). Từ máy Wazuh đã chuẩn bị:

```bash
sudo bash -c 'set -a; . /etc/siem-ai/env; set +a; bash /opt/siem-ai/ml/deploy/install_templates.sh'
sudo bash -c 'set -a; . /etc/siem-ai/env; set +a; bash /opt/siem-ai/ml/deploy/import_dashboards.sh'
sudo install -m 0644 /opt/siem-ai/ml/deploy/siem-ai.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now siem-ai
sudo journalctl -u siem-ai -f
sudo cat /var/lib/siem-ai/health.json
```

Kiểm tra `GET /wazuh-ai-alerts-*/_count` và `GET /wazuh-ai-incidents/_count` trong Dev Tools, lọc `configuration=G`. Index strict cũ có thể cần bổ sung mapping trước. Rollback bằng `sudo systemctl disable --now siem-ai`, giữ nguyên index Wazuh gốc.

Kết quả 006 là **reused-test**, cần holdout lab mới. NAT và địa chỉ dùng chung có thể gộp nhiều tác nhân vào một phiên. Priority band là mức hiển thị, không biểu diễn xác suất tấn công. Calibration AIT có thể lệch khi đổi môi trường; theo dõi phân phối và độ trễ trên mạng mới trước khi cân nhắc hiệu chỉnh bằng dữ liệu không nhãn. Chưa thử import hoặc ghi tài liệu lên Wazuh thật trong phiên này.

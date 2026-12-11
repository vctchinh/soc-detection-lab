# Bàn giao Behavioral Feature Engine — G1 và G2

G1 đạt **54/54 test**. G2 chạy xong trên `shaw` (train), xử lý **51.694 cảnh báo** trong **15,98 giây**, RSS đỉnh **206,13 MiB**. G2 **chưa đạt toàn bộ tiêu chí** vì 9,99% cảnh báo chạm trần `host_zc5`, cao hơn giới hạn 5%. G2 đo chất lượng phân phối đặc trưng và chi phí chạy, chưa đo hiệu quả phát hiện.

Đầu vào audit gồm log `shaw_wazuh.json` và `labels.csv`. Các cửa sổ của `shaw` được gắn sau khi trích xuất đặc trưng để mô tả phân bố và khả năng phân tách. Các tham số và bộ đặc trưng giữ nguyên sau khi xem kết quả.

## 1. Các tệp đã sửa và tạo

| Tệp | Lớp / hàm | Thay đổi |
| --- | --- | --- |
| `behavior/baseline.py` | `GuardedRing`, `_mid_rank` | Hai deque giới hạn lưu toàn bộ ô đóng và mẫu hoạt động đã qua guard. Tần suất hoạt động dùng deque đầu tiên. Cường độ, median/MAD và rank mid-rank dùng deque thứ hai. Guard winsorize ô vượt ngưỡng, ngừng nhận mẫu khi chuỗi ô hoạt động vượt ngưỡng kéo dài, rồi tiếp tục cập nhật khi gặp ô hoạt động bình thường. |
| `behavior/baseline.py` | `EnvPrior`, `robust_z` | Prior chỉ nhận mẫu dương đã qua guard, trả `None` khi dưới `MIN_BINS`, cache thứ tự mẫu và median/MAD. `robust_z` giữ công thức với sàn scale `sqrt(median + 1)`, hữu hạn khi median và MAD đều bằng 0. Engine cắt kết quả tại ±20. |
| `behavior/entities.py` | `Entities`, `resolve`, `is_internal` | CIDR cấu hình được, mặc định RFC1918. Với Suricata, host là đích nội bộ hoặc nguồn nội bộ của luồng đi ra. Trong luồng đi ra, khóa peer nằm trong `Entities.src` và là IP đích. Với log native, host là agent. Thêm `direction` làm đặc trưng phân loại. |
| `behavior/engine.py` | `BehaviorEngine.__init__`, `_full_block`, `_rank`, `process` | Dùng rank từ lịch sử riêng hoặc prior cùng loại. Cả hai thiếu thì raw rank là `None` và vector hóa điền 0,5. Nguồn rank chỉ nằm trong flags. Novelty và rarity cấp entity chỉ được tính ở trạng thái `known`. Cấu hình mạng nằm trong snapshot của engine phiên bản 002. |
| `behavior/features.py` | `FEATURE_SETS`, `flatten`, `vectorize` | Thay các z-score cũ bằng rank trong basic, thêm z-score cắt trần và tỷ lệ hoạt động trong extended. Chỉ `basic+ext+conf` đưa confidence vào vector. Log có dấu áp dụng cho z-score cắt trần khi vector hóa. |
| `ml/src/siem_ml_v2/audit_features.py` | `main`, `distribution`, `markdown_table`, `write_summary` | Kiểm tra đầu vào theo đúng scenario train và scope Wazuh. Audit toàn bộ đặc trưng dù chọn metadata `--feature-set` nào. Thêm rank theo nguồn, novelty theo trạng thái, host trước/sau D4, phân bố nguồn đã loại `unknown` và tóm tắt Markdown tiếng Việt. |
| `ml/tests_v2/test_behavior.py` | `BaselineTests`, `EngineTests` | Giữ 15 test hành vi cũ và thêm 6 test cho rank, burst định kỳ, scale, neutral novelty, CIDR và guard. Test đổi IP duy trì cùng loại nội/ngoại. |
| `ml/artifacts/v2/g2-shaw-audit-002/` | `g2_audit.json`, `g2_audit.md` | Số đo G2 và bảng tóm tắt tiếng Việt. |
| `ml/reports/BEHAVIOR_ENGINE_G1_G2_REPORT.md` | Báo cáo bàn giao | Kết quả G1, so sánh hai lần audit, tiêu chí G2 và công việc còn lại. |

Các đường dẫn bắt đầu bằng `behavior/` thuộc `ml/src/siem_ml_v2/`.

## 2. Kết quả test G1

Runtime WSL xác nhận Python **3.12.3**, NumPy **2.2.6**, SciPy **1.15.3**, scikit-learn **1.6.1**. Chạy `PYTHONPATH=ml/src:ml/tests_v2 ~/.cache/ait-v2-runtime-20261209-001/bin/python -B -m unittest discover -s ml/tests_v2`. **54 pass, 0 fail**, gồm 33 test scaffold/audit/ait_dev và 21 test hành vi. Các dòng train/validation/test trong suite là tên split của fixture tổng hợp.

```text
.................
----------------------------------------------------------------------
Ran 54 tests in 8.920s

OK
```

## 3. So sánh G2 lần 1 và lần 2

| Chỉ số | `g2-shaw-audit-001` | `g2-shaw-audit-002` |
| --- | ---: | ---: |
| Cảnh báo sau dedup | 51.694 | 51.694 |
| Toàn bộ cảnh báo, p50 / p99 | `host_z5` 10 / 4.671,07 | `host_rank5` 0,5469 / 1,0000 |
| `host_rank5` ngoài cửa sổ, p50 / p99 trước điền | Chưa đo | 0,4826 / 1,0000 |
| `host_zc5` p50 / p99, tỷ lệ chạm ±20 | Chưa có | 0,1499 / 20; 9,99% |
| `host_rule_novel`, host `new` | 100% dương (1.099 cảnh báo) | 100% `None` (16 cảnh báo) |
| `host_rule_novel`, host `known` | 22,84% dương (50.595) | 14,71% dương (51.678) |
| `src_rule_novel`, src `new` | 100% dương (1.091) | 100% `None` (1.095) |
| `src_rule_novel`, src `known` | 46,68% dương (21.205) | 49,57% dương (21.201) |
| `src_rule_novel`, src `evicted` | 100% dương (84) | 100% `None` (84) |
| Host duy nhất | 1.099 | 16, cả 16 thuộc RFC1918 |
| `host_conf ≥ 0,5` sau 24 giờ | 90,48% | 99,99% |
| `src_conf ≥ 0,5` sau 24 giờ | 34,37% | 23,15% |
| RSS đỉnh | 209,73 MiB | 206,13 MiB |
| Thời gian replay | 18,04 giây | 10,86 giây |
| Xác minh đầu vào, replay và tính thống kê | Chưa đo chung | 15,98 giây |

Host theo hướng gồm 2 inbound, 6 outbound, 3 internal, 0 external và 9 native (`n/a`). Một host có thể được đếm ở nhiều hướng. Ở host `new`, `host_family_novel` và `host_rule_rarity` đều `None` 16/16. Với host `known`, `host_family_novel` dương 3,92%, `host_rule_rarity` có p50 bằng 0,0463.

| Rank | Own | Prior | None |
| --- | ---: | ---: | ---: |
| `host_rank5` | 99,215% | 0,723% | 0,062% |
| `host_rank60` | 98,367% | 1,571% | 0,062% |
| `src_rank5` | 14,354% | 28,862% | 56,784% |

## 4. Khả năng phân tách mô tả

AUC so sánh mỗi phase với 45.933 cảnh báo ngoài cửa sổ, dùng đặc trưng sau khi điền giá trị trung tính. Cột số lượng đếm các cảnh báo ngoài có rank **lớn hơn** trung vị của phase. Các số đo này chỉ dùng để mô tả. Cảnh báo ngoài cửa sổ là dữ liệu chưa được gắn nhãn lành tính. Bảng đầy đủ của mọi đặc trưng nằm trong `g2_audit.md` và `g2_audit.json`.

| Phase | Số cảnh báo | AUC host_rank5 | Ngoài > p50 rank của phase | AUC host_rule_novel | Dương trong phase | Dương ngoài cửa sổ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| cracking | 443 | 0,587 | 17.181 | 0,474 | 0,00% | 5,24% |
| dirb | 4.459 | 0,950 | 0 | 0,974 | 100,00% | 5,24% |
| dnsteal | 104 | 0,344 | 30.383 | 0,474 | 0,00% | 5,24% |
| network_scans | 3 | 0,226 | 35.981 | 0,474 | 0,00% | 5,24% |
| privilege_escalation | 19 | 0,422 | 29.220 | 0,737 | 52,63% | 5,24% |
| reverse_shell | 3 | 0,070 | 42.526 | 0,474 | 0,00% | 5,24% |
| service_scans | 1 | 0,118 | 40.493 | 0,474 | 0,00% | 5,24% |
| wpscan | 729 | 0,946 | 0 | 0,974 | 100,00% | 5,24% |

## 5. Đối chiếu tiêu chí G2

| Tiêu chí | Trạng thái | Số đo |
| --- | --- | --- |
| `host_conf ≥ 0,5` ở ≥70% sau 24 giờ | Đạt | 45.153 / 45.158 cảnh báo, 99,99%. |
| Mỗi đặc trưng có biến thiên và tỷ lệ `None` ≤95% | Đạt | 25 đặc trưng số có ít nhất hai giá trị sau điền. Cả 5 đặc trưng phân loại có nhiều giá trị. Tỷ lệ `None` cao nhất là 58,99% ở `src_rule_novel`. |
| Kiểm tra riêng khi loại `src_status=unknown` | Đạt | 29.314 / 51.694 cảnh báo (56,71%) có src không xác định. Trên 22.380 cảnh báo còn lại, các đặc trưng `src_*` đều có biến thiên, tỷ lệ `None` cao nhất 5,27% ở `src_rule_novel`. |
| Ngoài cửa sổ, p50 `host_rank5` ∈ [0,3; 0,7], p99 ≤1,0 | Đạt | p50 0,4826 và p99 1,0000 trên 45.901 giá trị có mặt. Sau khi điền trung tính, p50 0,4833 và p99 1,0000. |
| `host_zc5` chạm trần ở ≤5% cảnh báo | **Không đạt** | 5.165 / 51.694 cảnh báo, 9,99%. Hiệu giữa số đếm hiện tại và median có thể vượt 20 lần scale của các ô hoạt động lịch sử. Phép cắt giữ giá trị hữu hạn nhưng nén các mức vượt ngưỡng vào cùng một giá trị. |
| Novelty của entity `new` là `None` ở 100% | Đạt | Host 16/16 cho cả ba trường novelty/rarity, src 1.095/1.095 cho `src_rule_novel`. |
| Host giảm từ 1.099 và thuộc mạng nội bộ | Đạt | 1.099 → 16, 0 host ngoài các CIDR cấu hình. |
| RSS <1 GiB, thời gian <120 giây | Đạt | 206,13 MiB và 15,98 giây. Thời gian tính đến trước khi ghi JSON/Markdown. |
| Bộ nhớ engine có giới hạn | Đạt | `memory_stats` cuối replay là 16 host, 677 src, 1.057 pair, 1.269 tombstone. Các cap tương ứng là 4.096 host, 8.192 src, 65.536 pair và 200.000 tombstone cho mỗi loại. Test flood kiểm tra cap khi số khóa tăng. Ring 5/60 phút giới hạn lần lượt 288/168 mẫu trên mỗi deque, prior giới hạn 4.096 mẫu trên mỗi độ rộng và loại entity. |

Để phân tích tỷ lệ chạm trần, có thể đếm thêm theo nguồn prior/own và theo độ rộng phân tán của baseline trên dữ liệu train, không cần biết phase. Giữ `host_zc5` trong bộ mở rộng và giữ nguyên ngưỡng trong lần bàn giao này.

## 6. Giới hạn dữ liệu

- `service_stop` và `webshell` có cửa sổ trong nhãn nhưng không có cảnh báo Wazuh đi qua pipeline để tính thống kê phase. `service_scans` chỉ có một cảnh báo, `network_scans` và `reverse_shell` mỗi phase có ba.
- `src_status=unknown` chiếm 56,71%. Các phân bố `src_*` trên toàn cảnh báo chịu ảnh hưởng của giá trị thiếu và điền trung tính.
- Audit ghi nhận **0 late event** trong luồng `shaw` của AIT. Hành vi khi late event đến sau watermark được kiểm tra bằng fixture G1.
- Đây là kết quả của một scenario train, với trạng thái khởi tạo rỗng và mạng mặc định RFC1918. Số đo chưa xác lập khả năng tổng quát hóa sang môi trường khác.

## 7. Công việc còn lại sau khi được duyệt

- **G3** — Smoke training không giám sát. So sánh `basic`, `basic+ext` và `basic+ext+conf` theo quy trình được duyệt.
- **G4** — Replay realtime. Kiểm tra parity ở điểm tích hợp, độ trễ, late event và khôi phục checkpoint.
- **G5** — Đánh giá hỗ trợ xếp hạng cảnh báo và bàn giao tích hợp Wazuh theo các cổng đánh giá đã duyệt.

Phiên này dừng sau G2, trước G3, G4, G5 và `ait-dev-005`. Không train, không fit Isolation Forest, không commit hay push.

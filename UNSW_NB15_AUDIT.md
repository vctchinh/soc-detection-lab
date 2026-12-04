# Kiểm toán bổ sung UNSW-NB15 cho SIEM

Ngày 04/12/2026, giờ Việt Nam. Repo `soc-detection-lab`, dữ liệu public ở `../datasets/public/UNSW/`, dữ liệu đối chiếu ở `../datasets/raw/`. Báo cáo này bổ sung [kiểm toán SIEM trước đó](DATASET_AUDIT_SIEM.md).

**VERIFIED** là giá trị đo từ tệp hoặc xác nhận từ tài liệu gốc, có nêu nguồn. **ESTIMATED** là ước tính hoặc thống kê reservoir. **INFERRED** là suy luận hoặc quyết định đề xuất. **UNKNOWN** là phần chưa có chứng cứ. Tất cả thời gian dữ liệu ghi UTC khi so cửa sổ.

## 1. Executive Summary

**CONDITIONAL GO** cho benchmark nhị phân offline trên UNSW, với vai trò split được xác minh và báo cáo metric theo mức trùng lặp của chính tập feature. **NO-GO** đưa model UNSW vào chấm điểm tự động trên SIEM hiện tại. Hướng có giá trị cho sản phẩm là xây adapter `event_type=flow`, kiểm tra đầu vào và replay độc lập. Giữ alert triage Wazuh là luồng riêng theo báo cáo trước, dùng severity/rule baseline trong lúc chờ nhãn.

1. **VERIFIED** `UNSW_NB15_training-set.csv` có 82,332 dòng, `UNSW_NB15_testing-set.csv` có 175,341. Quy ước công bố UNSW có kích thước theo chiều ngược lại, nên vai trò chỉ suy ra theo kích thước cho đến khi xác minh provenance.
2. **VERIFIED** Train* có 56,000 Normal và 119,341 Attack. Test* có 37,000 Normal và 45,332 Attack. Có đủ 9 attack category, nhưng Worms hiếm.
3. **VERIFIED** Có 8,541 (10.37%) dòng Test* trùng X42 với Train*, và 39,606 (48.11%) trùng theo phép chiếu model `pkt4`. Có key cùng feature nhưng khác nhãn, được lượng hóa ở mục 11.
4. **VERIFIED** 125,628/125,628 EVE flow có đủ input typed cho phép chiếu 6 field. Wazuh alert thiếu đầu vào flow hoàn tất. Parity duration, hướng, byte accounting và schema live chưa xác minh.
5. **VERIFIED** R102 đóng góp 123,837/125,628 (98.57%) flow raw. Các bảng shift tách all, R102, ngoài R102 và cửa sổ collect. Chưa có benign/attack đáng tin ở cấp flow local để đánh giá detector.

## 2. Environment & Resource Budget

| Hạng mục | VERIFIED |
|---|---|
| Máy audit | Ubuntu 24.04.5 LTS, kernel `7.0.0-44-generic`, 4 CPU logic Intel i7-8850H |
| RAM trước khi chạy | Tổng 6 158 680 064 B, khả dụng 3 418 517 504 B (~3,18 GiB); swap dùng 688 128 B |
| Đĩa trống | 4 085 747 712 B (~3,81 GiB) trên cả repo và `/tmp` |
| Công cụ | Python 3.12.3, stdlib, `/usr/bin/time -v`. Một tiến trình audit chính, cap mềm 600 MiB (~18,4% RAM khả dụng); từng projection giữ một bảng digest tối đa 300.000 key, kiểm RSS mỗi 10.000 dòng public và mỗi run local |

## 3. Repository & Dataset Inventory

| Path | Format | Bytes | Số record | Cột | Nguồn/vai trò | Time range | SHA-256 / trạng thái |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `../datasets/public/UNSW/UNSW_NB15_testing-set.csv` | CSV UTF-8 BOM | 32,293,018 | 175,341 | 45 | UNSW public, Train* | UNKNOWN | `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` |
| `../datasets/public/UNSW/UNSW_NB15_training-set.csv` | CSV UTF-8 BOM | 15,380,800 | 82,332 | 45 | UNSW public, Test* | UNKNOWN | `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` |
| `../datasets/public/UNSW/NUSW-NB15_features.csv` | CSV CP1252 | 4,044 | 49 | 4 | UNSW public, feature metadata | — | `c55f19cceebb6360dc50f44f8a5f246ccefbcf8a6c604ac1ad46e643869cafce` |
| `../datasets/raw/<run>/eve.json` | JSONL (20 tệp) | 89,899,444 | 126,678 | Nested | Suricata raw | 19/11/2026 UTC | Đọc lại; SHA từng file ở audit trước |
| `../datasets/raw/<run>/alerts.json` | JSONL (20 tệp) | 1,268,173 | 934 | Nested | Wazuh raw | 19/11/2026 UTC | Đọc lại; SHA từng file ở audit trước |
| `../datasets/raw/<run>/{run.json,ground_truth.csv,SHA256SUMS}` | JSON/CSV/text | 9,324 + 4,261 + 6,220 | 20 manifest run / 20 episode / 80 checksum | Theo metadata | Lab | 19/11/2026 UTC | Run manifest đọc lại; nhãn/checksum từ audit trước |
| `../datasets/snapshots/` | JSONL | Xem audit trước | — | — | Lịch sử tích lũy | — | Không đọc trong audit bổ sung |

Trong báo cáo này **Train*** và **Test*** là vai trò **INFERRED** theo kích thước UNSW công bố, tương ứng *tệp có tên vật lý* `UNSW_NB15_testing-set.csv` và `UNSW_NB15_training-set.csv`. Đổi vai trò ở cấu hình đọc có thể phục hồi quy ước benchmark sau khi xác minh nguồn. Lịch sử tải và checksum upstream cho các file local vẫn **UNKNOWN**. SHA-256 ghi dưới đây xác nhận chính các bytes đã kiểm toán.

## 4. Dataset Provenance & Sample Unit

UNSW công bố lưu lượng trong cyber range, tạo bằng IXIA PerfectStorm với hoạt động normal và hành vi tấn công mô phỏng, rồi dùng Argus, Bro và các thuật toán dẫn xuất. Hai CSV là bảng flow/connection đã tổng hợp và tách sẵn, với 42 predictor, hai cột target và một ID. Tệp metadata 49 mục mô tả bản gốc có IP, cổng và thời gian; các cột đó đã vắng trong split được giao. Phiên bản producer, cấu hình timeout, miền capture, thứ tự trước khi tính `ct_*`, quy tắc join nhãn từng dòng, checksum upstream và số capture độc lập trong hai CSV hiện **UNKNOWN**. Hồ sơ gốc công bố thêm PCAP, event list và ground-truth table; ba tệp audit không chứa các tài liệu đó. [Nguồn công bố UNSW](https://research.unsw.edu.au/projects/unsw-nb15-dataset), [định danh dataset của UNSW](https://doi.org/10.26190/5d7ac5b1e8485).

EVE `flow` là quan sát hai chiều xuất khi sensor ghi flow, `alert` là sự kiện rule, `http`/`tls`/`ssh` là log ứng dụng, `stats` là vận hành sensor. `alerts.json` bọc alert do Wazuh manager phát. Local `ground_truth.csv` chỉ mô tả episode lab; một flow xuất trong cửa sổ không mặc nhiên mang nhãn episode. Không có phép gộp, join hoặc gán y giữa hai miền.

## 5. Full Schema / Data Dictionary

**VERIFIED** Header hai split giống nhau, 45 cột. Bảng dùng thứ tự vật lý trong CSV. Cột Source chỉ tên/dtype khai báo trong `NUSW-NB15_features.csv`; đây là metadata bản gốc. Tên alias thống nhất theo split. `smeansz/dmeansz`, `Sintpkt/Dintpkt`, `res_bdy_len`, `ct_src_ ltm` và `Label` được chuẩn hóa theo cột hiện có. Các cột `_ip`, port và timestamp chỉ ở metadata được nêu trong mục 10. Cardinality đo trên giá trị đã parse, cap 4.096 giá trị riêng/cột/split. Missing% gộp missing, NaN, Inf và lỗi kiểu.

| Field | Dtype đọc | Ý nghĩa / đơn vị | Missing% Train* / Test* | Distinct Train* / Test* | Ví dụ đại diện | Nguồn metadata |
| --- | --- | --- | --- | --- | --- | --- |
| `id` | int parsed | ID dòng export | 0.00% / 0.00% | >4096 / >4096 | 1 | Không có trong metadata gốc |
| `dur` | float64 parsed | Thời lượng record, giây theo ngữ nghĩa Argus | 0.00% / 0.00% | >4096 / >4096 | 0 | dur (Float) |
| `proto` | str | Giao thức transaction, enum | 0.00% / 0.00% | 133 / 131 | tcp, udp, unas | proto (nominal) |
| `service` | str | Dịch vụ, enum; dấu `-` là giá trị gốc | 0.00% / 0.00% | 13 / 13 | -, dns, http | service (nominal) |
| `state` | str | Trạng thái theo giao thức, enum | 0.00% / 0.00% | 9 / 7 | INT, FIN, CON | state (nominal) |
| `spkts` | int parsed | Packet src→dst | 0.00% / 0.00% | 480 / 420 | 1 | Spkts (integer) |
| `dpkts` | int parsed | Packet dst→src | 0.00% / 0.00% | 443 / 436 | 0 | Dpkts (integer) |
| `sbytes` | int parsed | Byte src→dst theo exporter | 0.00% / 0.00% | >4096 / >4096 | 28 | sbytes (Integer) |
| `dbytes` | int parsed | Byte dst→src theo exporter | 0.00% / 0.00% | >4096 / 4,034 | 0 | dbytes (Integer) |
| `rate` | float64 parsed | Tốc độ packet/giây; công thức exporter chưa có | 0.00% / 0.00% | >4096 / >4096 | 0 | Không có trong metadata gốc; Argus + kiểm nghiệm |
| `sttl` | int parsed | TTL hướng đi, số hop còn lại | 0.00% / 0.00% | 11 / 11 | 0 | sttl (Integer) |
| `dttl` | int parsed | TTL hướng về, số hop còn lại | 0.00% / 0.00% | 6 / 8 | 0 | dttl (Integer) |
| `sload` | float64 parsed | Bit/giây hướng đi | 0.00% / 0.00% | >4096 / >4096 | 0 | Sload (Float) |
| `dload` | float64 parsed | Bit/giây hướng về | 0.00% / 0.00% | >4096 / >4096 | 0 | Dload (Float) |
| `sloss` | int parsed | Packet truyền lại hoặc bị bỏ chiều đi theo producer | 0.00% / 0.00% | 409 / 253 | 0 | sloss (Integer) |
| `dloss` | int parsed | Packet truyền lại hoặc bị bỏ chiều về theo producer | 0.00% / 0.00% | 370 / 311 | 0 | dloss (Integer) |
| `sinpkt` | float64 parsed | Khoảng cách packet hướng đi, ms | 0.00% / 0.00% | >4096 / >4096 | 0 | Sintpkt (Float) |
| `dinpkt` | float64 parsed | Khoảng cách packet hướng về, ms | 0.00% / 0.00% | >4096 / >4096 | 0 | Dintpkt (Float) |
| `sjit` | float64 parsed | Jitter hướng đi, ms | 0.00% / 0.00% | >4096 / >4096 | 0 | Sjit (Float) |
| `djit` | float64 parsed | Jitter hướng về, ms | 0.00% / 0.00% | >4096 / >4096 | 0 | Djit (Float) |
| `swin` | int parsed | TCP window quảng bá hướng đi, byte trước scale nếu lấy trường 16-bit | 0.00% / 0.00% | 13 / 11 | 0 | swin (integer) |
| `stcpb` | int parsed | TCP sequence base hướng đi, số nguyên 32-bit | 0.00% / 0.00% | >4096 / >4096 | 0 | stcpb (integer) |
| `dtcpb` | int parsed | TCP sequence base hướng về, số nguyên 32-bit | 0.00% / 0.00% | >4096 / >4096 | 0 | dtcpb (integer) |
| `dwin` | int parsed | TCP window quảng bá hướng về, cùng caveat | 0.00% / 0.00% | 7 / 14 | 0 | dwin (integer) |
| `tcprtt` | float64 parsed | Thời gian setup TCP = SYN-ACK wait + ACK wait, giây suy ra từ ngữ nghĩa elapsed | 0.00% / 0.00% | >4096 / >4096 | 0 | tcprtt (Float) |
| `synack` | float64 parsed | SYN → SYN-ACK, giây suy ra | 0.00% / 0.00% | >4096 / >4096 | 0 | synack (Float) |
| `ackdat` | float64 parsed | SYN-ACK → ACK, giây suy ra | 0.00% / 0.00% | >4096 / >4096 | 0 | ackdat (Float) |
| `smean` | int parsed | Mean size packet hướng đi, byte/packet | 0.00% / 0.00% | 1,357 / 1,282 | 28 | smeansz (integer) |
| `dmean` | int parsed | Mean size packet hướng về, byte/packet | 0.00% / 0.00% | 1,328 / 1,222 | 0 | dmeansz (integer) |
| `trans_depth` | int parsed | Độ sâu pipeline giao dịch HTTP, count | 0.00% / 0.00% | 11 / 8 | 0 | trans_depth (integer) |
| `response_body_len` | int parsed | Độ dài nội dung phản hồi HTTP không nén, byte | 0.00% / 0.00% | 2,386 / 1,190 | 0 | res_bdy_len (integer) |
| `ct_srv_src` | int parsed | Số connection cùng service/source trong 100 connection | 0.00% / 0.00% | 52 / 57 | 1 | ct_srv_src (integer) |
| `ct_state_ttl` | int parsed | Số connection theo state và khoảng TTL; bucket/timing chưa xác minh | 0.00% / 0.00% | 5 / 7 | 0 | ct_state_ttl (Integer) |
| `ct_dst_ltm` | int parsed | Số connection cùng destination trong 100 connection | 0.00% / 0.00% | 50 / 50 | 1 | ct_dst_ltm (integer) |
| `ct_src_dport_ltm` | int parsed | Số connection cùng source/destination port trong 100 connection | 0.00% / 0.00% | 47 / 50 | 1 | ct_src_dport_ltm (integer) |
| `ct_dst_sport_ltm` | int parsed | Số connection cùng destination/source port trong 100 connection | 0.00% / 0.00% | 32 / 33 | 1 | ct_dst_sport_ltm (integer) |
| `ct_dst_src_ltm` | int parsed | Số connection cùng cặp destination/source trong 100 connection | 0.00% / 0.00% | 54 / 57 | 1 | ct_dst_src_ltm (integer) |
| `is_ftp_login` | int parsed | Cờ FTP login theo metadata; domain thực tế có giá trị ngoài nhị phân | 0.00% / 0.00% | 4 / 3 | 0 | is_ftp_login (Binary) |
| `ct_ftp_cmd` | int parsed | Số flow có lệnh FTP | 0.00% / 0.00% | 4 / 3 | 0 | ct_ftp_cmd (integer) |
| `ct_flw_http_mthd` | int parsed | Số flow có HTTP method được xét | 0.00% / 0.00% | 11 / 8 | 0 | ct_flw_http_mthd (Integer) |
| `ct_src_ltm` | int parsed | Số connection cùng source trong 100 connection | 0.00% / 0.00% | 50 / 50 | 1 | ct_src_ ltm (integer) |
| `ct_srv_dst` | int parsed | Số connection cùng service/destination trong 100 connection | 0.00% / 0.00% | 52 / 57 | 1 | ct_srv_dst (integer) |
| `is_sm_ips_ports` | int parsed | Cờ nguồn và đích cùng IP và cùng port | 0.00% / 0.00% | 2 / 2 | 0 | is_sm_ips_ports (Binary) |
| `attack_cat` | str | Nhãn loại attack hoặc `Normal` | 0.00% / 0.00% | 10 / 10 | Normal, Generic, Exploits | attack_cat (nominal) |
| `label` | int parsed | 0 normal, 1 attack | 0.00% / 0.00% | 2 / 2 | 0 | Label (binary) |

Dải số hoặc chiều dài chuỗi. Min/max đo toàn bộ, p01/p50/p95/p99 **ESTIMATED** bằng reservoir (seed 6179, 4.096 giá trị/cột/split). Zero là số 0 thật trong CSV, chưa suy diễn zero có nghĩa không áp dụng cho TTL/window/handshake.

| Field | Train* min / p01 / p50 / p95 / p99 / max | Test* min / p01 / p50 / p95 / p99 / max | Zero Train* / Test* |
| --- | --- | --- | --- |
| `id` | 1 / 2,290 / 88,264 / 166,652 / 173,518 / 175,341 | 1 / 930 / 41,980 / 78,619 / 81,645 / 82,332 | 0 / 0 |
| `dur` | 0 / 0 / 0.001129 / 3.062863 / 45.649635 / 59.999989 | 0 / 0 / 0.00625 / 2.260341 / 16.552114 / 59.999989 | 2,657 / 950 |
| `proto` | 2 / 3 / 3 / 4 / 7 / 11 | 2 / 3 / 3 / 4 / 6 / 11 | 0 / 0 |
| `service` | 1 / 1 / 1 / 4 / 8 / 8 | 1 / 1 / 1 / 4 / 8 / 8 | 0 / 0 |
| `state` | 2 / 3 / 3 / 3 / 3 / 3 | 3 / 3 / 3 / 3 / 3 / 3 | 0 / 0 |
| `spkts` | 1 / 1 / 2 / 64 / 236 / 9,616 | 1 / 1 / 6 / 60 / 248 / 10,646 | 0 / 0 |
| `dpkts` | 0 / 0 / 2 / 62 / 368 / 10,974 | 0 / 0 / 2 / 53 / 236 / 11,018 | 84,282 / 36,006 |
| `sbytes` | 28 / 46 / 400 / 17,266 / 99,004 / 12,965,233 | 24 / 46 / 534 / 17,266 / 126,355 / 14,355,774 | 0 / 0 |
| `dbytes` | 0 / 0 / 162 / 48,710 / 501,566 / 14,655,550 | 0 / 0 / 178 / 30,622 / 308,032 / 14,657,531 | 84,282 / 36,006 |
| `rate` | 0 / 0 / 3108.8082 / 333333.32 / 1000000 / 1000000 | 0 / 0 / 2620.7007 / 333333.32 / 1000000 / 1000000 | 2,969 / 999 |
| `sttl` | 0 / 0 / 254 / 254 / 254 / 255 | 0 / 0 / 254 / 254 / 254 / 255 | 3,162 / 1,048 |
| `dttl` | 0 / 0 / 29 / 252 / 252 / 254 | 0 / 0 / 29 / 252 / 252 / 253 | 84,372 / 36,067 |
| `sload` | 0 / 0 / 840654.38 / 2.6666666e+08 / 8e+08 / 5.9880003e+09 | 0 / 0 / 603818.94 / 2.6666666e+08 / 8.016e+08 / 5.2680003e+09 | 2,977 / 999 |
| `dload` | 0 / 0 / 1647.7222 / 4490890 / 14593589 / 22422730 | 0 / 0 / 2172.8694 / 3186872.8 / 13317131 / 20821108 | 84,290 / 36,013 |
| `sloss` | 0 / 0 / 0 / 11 / 34 / 4,803 | 0 / 0 / 1 / 11 / 35 / 5,319 | 95,448 / 39,320 |
| `dloss` | 0 / 0 / 0 / 24 / 113 / 5,484 | 0 / 0 / 1 / 18 / 178 / 5,507 | 96,637 / 41,204 |
| `sinpkt` | 0 / 0.001 / 0.267619 / 219.786 / 16040.164 / 84371.496 | 0 / 0.001 / 0.577302 / 194.814 / 60000.496 / 60009.992 | 601 / 181 |
| `dinpkt` | 0 / 0 / 0.004 / 156.2388 / 447.18847 / 56716.824 | 0 / 0 / 0.009 / 164.66672 / 487.37116 / 57739.24 | 84,293 / 36,015 |
| `sjit` | 0 / 0 / 0 / 9526.8095 / 28331.107 / 1460480 | 0 / 0 / 17.011333 / 9215.0089 / 31094.977 / 1483830.9 | 88,494 / 38,650 |
| `djit` | 0 / 0 / 0 / 3143.6336 / 9894.6605 / 289388.27 | 0 / 0 / 0 / 2684.6266 / 9839.7746 / 463199.24 | 93,743 / 41,552 |
| `swin` | 0 / 0 / 0 / 255 / 255 / 255 | 0 / 0 / 255 / 255 / 255 / 255 | 95,395 / 39,237 |
| `stcpb` | 0 / 0 / 0 / 3,867,187,076 / 4,179,663,178 / 4,294,958,913 | 0 / 0 / 0 / 3,876,104,621 / 4,209,572,666 / 4,294,949,667 | 96,246 / 40,881 |
| `dtcpb` | 0 / 0 / 0 / 3,802,656,654 / 4,221,370,156 / 4,294,881,924 | 0 / 0 / 12,732,873 / 3,891,827,237 / 4,203,157,650 / 4,294,880,717 | 96,252 / 40,894 |
| `dwin` | 0 / 0 / 0 / 255 / 255 / 255 | 0 / 0 / 0 / 255 / 255 / 255 | 96,253 / 40,904 |
| `tcprtt` | 0 / 0 / 0 / 0.195675 / 0.29149 / 2.518893 | 0 / 0 / 0 / 0.211909 / 0.342876 / 3.821465 | 96,300 / 41,127 |
| `synack` | 0 / 0 / 0 / 0.102587 / 0.154271 / 2.100352 | 0 / 0 / 0 / 0.113901 / 0.188841 / 3.226788 | 96,300 / 41,127 |
| `ackdat` | 0 / 0 / 0 / 0.094473 / 0.147137 / 1.520884 | 0 / 0 / 0 / 0.100843 / 0.170768 / 2.928778 | 96,301 / 41,160 |
| `smean` | 28 / 45 / 73 / 638 / 1,174 / 1,504 | 24 / 39 / 66 / 667 / 1,137 / 1,504 | 0 / 0 |
| `dmean` | 0 / 0 / 44 / 785 / 1,252 / 1,458 | 0 / 0 / 44 / 647 / 1,185 / 1,500 | 84,282 / 36,006 |
| `trans_depth` | 0 / 0 / 0 / 1 / 1 / 172 | 0 / 0 / 0 / 1 / 1 / 131 | 157,501 / 74,750 |
| `response_body_len` | 0 / 0 / 0 / 174 / 4,233 / 6,558,056 | 0 / 0 / 0 / 135 / 3,924 / 5,242,880 | 164,047 / 76,675 |
| `ct_srv_src` | 1 / 1 / 5 / 33 / 42 / 63 | 1 / 1 / 5 / 36 / 45 / 63 | 0 / 0 |
| `ct_state_ttl` | 0 / 0 / 1 / 2 / 6 / 6 | 0 / 0 / 1 / 2 / 6 / 6 | 40,791 / 17,045 |
| `ct_dst_ltm` | 1 / 1 / 2 / 24 / 34 / 51 | 1 / 1 / 2 / 25 / 41 / 59 | 0 / 0 |
| `ct_src_dport_ltm` | 1 / 1 / 1 / 21 / 34 / 51 | 1 / 1 / 1 / 25 / 43 / 59 | 0 / 0 |
| `ct_dst_sport_ltm` | 1 / 1 / 1 / 17 / 18 / 46 | 1 / 1 / 1 / 19 / 25 / 38 | 0 / 0 |
| `ct_dst_src_ltm` | 1 / 1 / 3 / 33 / 40 / 65 | 1 / 1 / 3 / 38 / 47 / 63 | 0 / 0 |
| `is_ftp_login` | 0 / 0 / 0 / 0 / 1 / 4 | 0 / 0 / 0 / 0 / 0 / 2 | 172,774 / 81,654 |
| `ct_ftp_cmd` | 0 / 0 / 0 / 0 / 1 / 4 | 0 / 0 / 0 / 0 / 0 / 2 | 172,774 / 81,652 |
| `ct_flw_http_mthd` | 0 / 0 / 0 / 1 / 1 / 30 | 0 / 0 / 0 / 1 / 1 / 16 | 157,501 / 74,752 |
| `ct_src_ltm` | 1 / 1 / 3 / 26 / 34 / 60 | 1 / 1 / 3 / 25 / 43 / 60 | 0 / 0 |
| `ct_srv_dst` | 1 / 1 / 4 / 33 / 40 / 62 | 1 / 1 / 5 / 36 / 46 / 62 | 0 / 0 |
| `is_sm_ips_ports` | 0 / 0 / 0 / 0 / 1 / 1 | 0 / 0 / 0 / 0 / 1 / 1 | 172,579 / 81,416 |
| `attack_cat` | 3 / 3 / 7 / 14 / 14 / 14 | 3 / 3 / 6 / 9 / 14 / 14 | 0 / 0 |
| `label` | 0 / 0 / 1 / 1 / 1 / 1 | 0 / 0 / 1 / 1 / 1 / 1 | 56,000 / 37,000 |

## 6. Data Quality

| Split | Rows | Cells | Missing | NaN | Inf | Invalid dtype | Negative numeric | Width errors | Whitespace cells |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Train* | 175,341 | 7,890,345 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Test* | 82,332 | 3,704,940 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

CSV được đọc bằng strict parser `utf-8-sig`; metadata CP1252. “Missing” gồm chuỗi rỗng hoặc sentinel NULL/None/NA/N/A. `service="-"` giữ như danh mục có nghĩa theo metadata. Đếm negative trên numeric đã parse. Không có timestamp/source/capture trong schema split, nên không thử time-order theo `id`.

**Train*.** `id` từ 1 đến 175,341, 0 duplicate, 0 bước không liên tiếp. `service=-` 94,168 (53.71%). Protocol phổ biến: tcp=79,946, udp=63,283, unas=12,084, arp=2,859, ospf=2,595, sctp=1,150, any=300, gre=225. State toàn bộ: CON=13,152, ECO=12, FIN=77,825, INT=82,275, PAR=1, REQ=1,991, RST=83, URN=1, no=1. Service toàn bộ: -=94,168, dhcp=94, dns=47,294, ftp=3,428, ftp-data=3,995, http=18,724, irc=25, pop3=1,105, radius=12, smtp=5,058, snmp=80, ssh=1,302, ssl=56.

**Test*.** `id` từ 1 đến 82,332, 0 duplicate, 0 bước không liên tiếp. `service=-` 47,153 (57.27%). Protocol phổ biến: tcp=43,095, udp=29,418, unas=3,515, arp=987, ospf=676, sctp=324, any=96, gre=88. State toàn bộ: ACC=4, CLO=1, CON=6,982, FIN=39,339, INT=34,163, REQ=1,842, RST=1. Service toàn bộ: -=47,153, dhcp=26, dns=21,367, ftp=1,552, ftp-data=1,396, http=8,287, irc=5, pop3=423, radius=9, smtp=1,851, snmp=29, ssh=204, ssl=30.

**Outlier.** Dùng Tukey fences từ Q1/Q3 reservoir, sau đó đếm chính xác số dòng ngoài các fence đã ước tính. IQR=0 bị loại riêng để tránh đánh dấu toàn bộ nonzero hợp lệ là outlier. Không xóa/winsorize dữ liệu nguồn; threshold preprocessing học từ train nếu chạy benchmark sau.

| Feature | Train* outlier/count (%) [fence] | Test* outlier/count (%) [fence] |
| --- | --- | --- |
| `dur` | 16,313 (9.30%) [-0.967801, 1.613023] | 6,016 (7.31%) [-1.060447, 1.767433] |
| `spkts` | 24,675 (14.07%) [-13, 27] | 10,196 (12.38%) [-13, 27] |
| `dpkts` | 20,830 (11.88%) [-15, 25] | 8,907 (10.82%) [-15, 25] |
| `sbytes` | 22,716 (12.96%) [-1896, 3464] | 9,302 (11.30%) [-1632, 3024] |
| `dbytes` | 31,863 (18.17%) [-1278, 2130] | 12,543 (15.23%) [-1305, 2175] |
| `rate` | 17,340 (9.89%) [-187419.07, 312451.44] | 6,201 (7.53%) [-166594.5, 277734.47] |
| `sttl` | 0 (0.00%) [-226, 542] | 0 (0.00%) [-226, 542] |
| `dttl` | 0 (0.00%) [-378, 630] | 0 (0.00%) [-378, 630] |
| `sload` | 13,518 (7.71%) [-1.3330173e+08, 2.2220326e+08] | 6,712 (8.15%) [-98153708, 1.636195e+08] |
| `dload` | 37,882 (21.60%) [-42533.757, 70889.595] | 17,760 (21.57%) [-27906.812, 46511.353] |
| `sloss` | 11,467 (6.54%) [-4.5, 7.5] | 5,499 (6.68%) [-4.5, 7.5] |
| `dloss` | 28,388 (16.19%) [-3, 5] | 11,272 (13.69%) [-3, 5] |
| `sinpkt` | 15,038 (8.58%) [-81.708079, 136.20146] | 5,679 (6.90%) [-94.975499, 158.31383] |
| `dinpkt` | 12,519 (7.14%) [-81.313155, 135.52193] | 4,780 (5.81%) [-94.173, 156.955] |
| `sjit` | 17,523 (9.99%) [-3848.7695, 6414.6159] | 6,519 (7.92%) [-4740.7988, 7901.3314] |
| `djit` | 20,560 (11.73%) [-172.59727, 287.66211] | 8,900 (10.81%) [-182.35112, 303.91854] |
| `swin` | 0 (0.00%) [-382.5, 637.5] | 0 (0.00%) [-382.5, 637.5] |
| `stcpb` | 0 (0.00%) [-3.018262e+09, 5.0304367e+09] | 0 (0.00%) [-3.200872e+09, 5.3347867e+09] |
| `dtcpb` | 0 (0.00%) [-2.8571167e+09, 4.7618612e+09] | 0 (0.00%) [-3.2446021e+09, 5.4076702e+09] |
| `dwin` | 0 (0.00%) [-382.5, 637.5] | 0 (0.00%) [-382.5, 637.5] |
| `tcprtt` | 12,781 (7.29%) [-0.105807, 0.176345] | 2,389 (2.90%) [-0.1511595, 0.2519325] |
| `synack` | 33,007 (18.82%) [-0.0332055, 0.0553425] | 3,659 (4.44%) [-0.073578, 0.12263] |
| `ackdat` | 7,001 (3.99%) [-0.061404, 0.10234] | 2,945 (3.58%) [-0.0699435, 0.1165725] |
| `smean` | 20,725 (11.82%) [-7.5, 164.5] | 11,928 (14.49%) [-7.5, 164.5] |
| `dmean` | 23,359 (13.32%) [-133.5, 222.5] | 10,018 (12.17%) [-124.5, 207.5] |
| `trans_depth` | IQR=0; zero 157,501 (89.83%) | IQR=0; zero 74,750 (90.79%) |
| `response_body_len` | IQR=0; zero 164,047 (93.56%) | IQR=0; zero 76,675 (93.13%) |
| `ct_srv_src` | 19,390 (11.06%) [-13, 27] | 10,093 (12.26%) [-11.5, 24.5] |
| `ct_state_ttl` | 1,930 (1.10%) [-0.5, 3.5] | 1,833 (2.23%) [-0.5, 3.5] |
| `ct_dst_ltm` | 22,152 (12.63%) [-8, 16] | 11,153 (13.55%) [-5, 11] |
| `ct_src_dport_ltm` | 30,357 (17.31%) [-6.5, 13.5] | 11,476 (13.94%) [-3.5, 8.5] |
| `ct_dst_sport_ltm` | 34,419 (19.63%) [-3.5, 8.5] | 10,907 (13.25%) [-2, 6] |
| `ct_dst_src_ltm` | 21,035 (12.00%) [-14, 26] | 12,789 (15.53%) [-6.5, 13.5] |
| `is_ftp_login` | IQR=0; zero 172,774 (98.54%) | IQR=0; zero 81,654 (99.18%) |
| `ct_ftp_cmd` | IQR=0; zero 172,774 (98.54%) | IQR=0; zero 81,652 (99.17%) |
| `ct_flw_http_mthd` | IQR=0; zero 157,501 (89.83%) | IQR=0; zero 74,752 (90.79%) |
| `ct_src_ltm` | 11,272 (6.43%) [-11, 21] | 9,579 (11.63%) [-8, 16] |
| `ct_srv_dst` | 19,341 (11.03%) [-13, 27] | 10,040 (12.19%) [-11.5, 24.5] |
| `is_sm_ips_ports` | IQR=0; zero 172,579 (98.42%) | IQR=0; zero 81,416 (98.89%) |

**Kiểm công thức và miền.** `abs_tol=1e-5`, `rel_tol=1e-4` mặc định. Mean kiểm làm tròn integer và sai số nửa byte. `tcprtt` tolerance 2 µs. Tỷ lệ có mẫu số theo số dòng đủ điều kiện. Kết quả quan hệ số học trong CSV, không xác lập công thức exporter.

| Probe | Train* | Test* |
| --- | --- | --- |
| dload:8*bytes*(n-1)/(n*dur) | 40,867/91,059 (44.88%) | 18,677/46,308 (40.33%) |
| dload:8*bytes/dur | 81,627/172,684 (47.27%) | 35,077/81,382 (43.10%) |
| dmean:deviation<=0.5 | 91,059/91,059 (100.00%) | 46,326/46,326 (100.00%) |
| dmean:round(bytes/pkts) | 89,476/91,059 (98.26%) | 45,244/46,326 (97.66%) |
| dtcpb:domain_error | 0 | 0 |
| dttl:domain_error | 0 | 0 |
| dur_zero | 2,657 | 950 |
| dur_zero_nonzero_rate | 4 | 18 |
| dwin:domain_error | 0 | 0 |
| is_ftp_login:domain_error | 22 | 4 |
| is_sm_ips_ports:domain_error | 0 | 0 |
| label:domain_error | 0 | 0 |
| packets_zero | 0 | 0 |
| rate:(n-1)/dur | 172,684/172,684 (100.00%) | 80,131/81,382 (98.46%) |
| rate:n/dur | 8/172,684 (0.005%) | 37/81,382 (0.05%) |
| sload:8*bytes*(n-1)/(n*dur) | 117,874/172,684 (68.26%) | 50,345/81,382 (61.86%) |
| sload:8*bytes/dur | 0/172,684 (0.00%) | 31/81,382 (0.04%) |
| smean:deviation<=0.5 | 175,341/175,341 (100.00%) | 82,332/82,332 (100.00%) |
| smean:round(bytes/pkts) | 173,698/175,341 (99.06%) | 81,685/82,332 (99.21%) |
| stcpb:domain_error | 0 | 0 |
| sttl:domain_error | 0 | 0 |
| swin:domain_error | 0 | 0 |
| tcprtt:synack+ackdat | 175,341/175,341 (100.00%) | 82,332/82,332 (100.00%) |
| zero_dst_packet_nonzero_bytes | 0 | 0 |

**Diễn giải chất lượng.** Hai split không có missing, NaN, Inf hay lỗi kiểu trong 11.595.285 cell đã đọc. `is_ftp_login` có 22 giá trị ngoài miền 0/1 ở Train* và 4 ở Test*, nên giữ bản gốc và loại khỏi hợp đồng. `rate ≈ (spkts+dpkts−1)/dur` khớp mọi dòng Train* có duration dương và 98,46% Test*. Công thức `8×bytes/dur` khớp dưới 0,05% với `sload` ở mỗi split. Các kết quả này chặn việc tự thay `rate` hoặc `sload` bằng phép chia đơn giản trong adapter.

## 7. Label Audit

| Nhãn | Train* count (%) | Test* count (%) |
| --- | --- | --- |
| label=0 | 56,000 (31.94%) | 37,000 (44.94%) |
| label=1 | 119,341 (68.06%) | 45,332 (55.06%) |
| Analysis | 2,000 (1.14%) | 677 (0.82%) |
| Backdoor | 1,746 (1.00%) | 583 (0.71%) |
| DoS | 12,264 (6.99%) | 4,089 (4.97%) |
| Exploits | 33,393 (19.04%) | 11,132 (13.52%) |
| Fuzzers | 18,184 (10.37%) | 6,062 (7.36%) |
| Generic | 40,000 (22.81%) | 18,871 (22.92%) |
| Normal | 56,000 (31.94%) | 37,000 (44.94%) |
| Reconnaissance | 10,491 (5.98%) | 3,496 (4.25%) |
| Shellcode | 1,133 (0.65%) | 378 (0.46%) |
| Worms | 130 (0.07%) | 44 (0.05%) |

**VERIFIED cross-tab** Train* 0/Normal=56,000, 1/Analysis=2,000, 1/Backdoor=1,746, 1/DoS=12,264, 1/Exploits=33,393, 1/Fuzzers=18,184, 1/Generic=40,000, 1/Reconnaissance=10,491, 1/Shellcode=1,133, 1/Worms=130. Test* 0/Normal=37,000, 1/Analysis=677, 1/Backdoor=583, 1/DoS=4,089, 1/Exploits=11,132, 1/Fuzzers=6,062, 1/Generic=18,871, 1/Reconnaissance=3,496, 1/Shellcode=378, 1/Worms=44. Mỗi tỷ lệ ở bảng chia cho số dòng trong split. Nhãn được công bố theo connection UNSW; không có tệp event list/ground-truth nguồn để tái kiểm chính xác từng annotation. Independent capture groups UNKNOWN. Mâu thuẫn giữa `label` và taxonomy trong cùng dòng khác với mâu thuẫn giữa nhiều dòng có cùng vector (mục 11).

Số attack theo dải ID export minh họa cấu trúc thứ tự. Dải `j` dùng row `index // 10.000` (index từ 1). | Split | Dải | Normal | Attack |
| --- | --- | --- | --- |
| declared_test | 0 | 9999 | 0 |
| declared_test | 1 | 10000 | 0 |
| declared_test | 2 | 10000 | 0 |
| declared_test | 3 | 10000 | 0 |
| declared_test | 4 | 7912 | 2088 |
| declared_test | 5 | 0 | 10000 |
| declared_test | 6 | 770 | 9230 |
| declared_test | 7 | 1194 | 8806 |
| declared_test | 8 | 1834 | 8166 |
| declared_test | 9 | 530 | 9470 |
| declared_test | 10 | 2270 | 7730 |
| declared_test | 11 | 1491 | 8509 |
| declared_test | 12 | 0 | 10000 |
| declared_test | 13 | 0 | 10000 |
| declared_test | 14 | 0 | 10000 |
| declared_test | 15 | 0 | 10000 |
| declared_test | 16 | 0 | 10000 |
| declared_test | 17 | 0 | 5342 |
| declared_train | 0 | 243 | 9756 |
| declared_train | 1 | 0 | 10000 |
| declared_train | 2 | 6639 | 3361 |
| declared_train | 3 | 10000 | 0 |
| declared_train | 4 | 3638 | 6362 |
| declared_train | 5 | 0 | 10000 |
| declared_train | 6 | 4147 | 5853 |
| declared_train | 7 | 10000 | 0 |
| declared_train | 8 | 2333 | 0 |

Khi dự đoán `label`, loại `attack_cat` khỏi X. Khi dự đoán `attack_cat`, loại `label` khỏi X. `Normal` là negative theo taxonomy public. Trong local, hạng `success=no`, rule level thấp, không phát alert hoặc record ngoài cửa sổ đều chưa xác lập benign. Bốn scenario local không đồng nhất với chín attack category của UNSW. Nhãn public có thể gộp nhị phân để benchmark trong miền, còn phân lớp hiếm nên báo hỗ trợ và độ bất định. Không tái gán nhãn các feature vector mâu thuẫn.

## 8. Leakage Audit

| Trường / tín hiệu | Bằng chứng và nguy cơ | Quyết định |
|---|---|---|
| `label`, `attack_cat` | Targets được mã hóa chéo; bảng mục 7 đo trực tiếp | Loại cả hai khỏi X và khỏi group key |
| `id`, vị trí theo dòng, tên file | ID reset ở từng split, liên hệ thứ tự xuất và lớp. Tên file vật lý có dấu hiệu đảo | ID/file metadata-only, không group theo ID xuyên hai file |
| Các exact key và phép chiếu X | Mục 11 đo overlap khác nhau theo tập feature. Flow bằng vector rút gọn có thể là các sự kiện hợp lệ độc lập | Group bằng chính X đưa vào model hoặc phiên/capture thật nếu có; báo metric theo seen/unseen, không coi collapse là ground truth dedup |
| `ct_srv_src`, `ct_srv_dst`, `ct_*_ltm`, `ct_state_ttl` | Lịch sử endpoint/TTL/state có thể mang dấu vân tay range. Mốc sort, cửa sổ đúng cách và cách xử lý tie/future không rõ; split public không có thời gian để tái hiện | Loại khỏi contract production. Benchmark full chỉ so như thí nghiệm nội miền có caveat và ablation bỏ nhóm `ct_*` |
| `sttl`, `dttl`, `swin`, `dwin`, `stcpb`, `dtcpb`, `state`, `service`, `is_sm_ips_ports` | Có thể phân biệt cấu hình range, generator, service hoặc thiết bị. Số TCP sequence base không phải feature hành vi ổn định | Loại khỏi contract v0; thử ablation offline theo nhóm trước khi diễn giải |
| `rate`, `sload`, `dload`, `smean`, `dmean`, `tcprtt`, `synack`, `ackdat` | Có liên hệ số học và quan sát cả flow. Sai số do làm tròn và producer. Đo công thức ở mục 6 | Loại khỏi baseline contract; derive chỉ khi kiểm đúng mẫu số, đơn vị và available time |
| `app_proto` / `proto` và counters | `proto` có thể học prior của traffic generator. Cùng byte/packet directions chưa chứng minh cùng quy tắc flow | Phải có baseline protocol-only, ablation bỏ proto và kiểm chéo theo protocol. `service` và `app_proto` tách khác vocab |
| EVE `flow_id`, IP, cổng, timestamp, `rule.id`, MITRE, `full_log`, `previous_output` | Metadata join và fingerprint sensor, nội dung rule hay hậu nghiệm. Alert Wazuh có thể đã bọc EVE | Drop khỏi behavior X; dùng ID/tuple chính xác chỉ cho đối soát nội bộ và split. Rule severity có thể làm baseline triage riêng |
| Thống kê toàn bộ data, test feedback, duration hoặc history tương lai | Imputer/scaler/percentile/encoding chọn dựa trên test làm lạc quan. Flow counters chỉ có khi event đến | Fit tất cả state trên train; threshold từ validation; test khóa. Inference dùng thời điểm emit, không ghi score hồi tố về start/end |

## 9. Actual SIEM Log Schema & Redacted Samples

`wazuh/ossec.conf.snippet:2–5` cấu hình agent đọc `/var/log/suricata/eve.json`, `docs/architecture.md:3–13` mô tả luồng đến Wazuh manager, indexer rồi Dashboard. Screenshot `docs/screenshots/day6/threat-hunting-tiered-alerts.png` cho thấy dữ liệu dạng alert với `rule.*`; index vật lý và pipeline live **UNKNOWN**. Các phép đo sau đọc lại cả `eve.json` lẫn `alerts.json` của 20 run raw. Chúng không giả định Wazuh đang index mọi EVE `flow`, hoặc `data.flow_id` join lossless với `flow_id` EVE. Audit trước đã đo 0/143 chuỗi ID bằng nhau khi đối chiếu envelope với `full_log`, 117/130 Wazuh Suricata khớp canonical EVE alert cùng run trong tập kiểm tra trước.

Mẫu từ record đã đọc. Chỉ giữ feature allowlist, nhóm log và nhãn public. Có một Normal và một Attack từ mỗi split, hai mẫu EVE flow, hai EVE alert, hai Wazuh Suricata và hai Wazuh SSH. `null` nghĩa đầu vào vắng, counter Wazuh dạng chuỗi được giữ kiểu gốc. Không in địa chỉ, port, ID, payload hoặc user.

**Train***

```jsonl
{"attack_cat": "Normal", "dbytes": 172, "dpkts": 4, "dur": 0.121478, "label": 0, "proto": "tcp", "sbytes": 258, "service": "-", "spkts": 6, "state": "FIN"}
{"attack_cat": "Backdoor", "dbytes": 0, "dpkts": 0, "dur": 9e-06, "label": 1, "proto": "ddp", "sbytes": 200, "service": "-", "spkts": 2, "state": "INT"}
```

**Test***

```jsonl
{"attack_cat": "Normal", "dbytes": 0, "dpkts": 0, "dur": 1.1e-05, "label": 0, "proto": "udp", "sbytes": 496, "service": "-", "spkts": 2, "state": "INT"}
{"attack_cat": "Reconnaissance", "dbytes": 0, "dpkts": 0, "dur": 0.921987, "label": 1, "proto": "ospf", "sbytes": 1280, "service": "-", "spkts": 20, "state": "INT"}
```

**alert**

```jsonl
{"dbytes": 0, "dpkts": 0, "dur": null, "proto": "TCP", "sbytes": 60, "scope": "root", "spkts": 1, "subtype": "alert"}
{"dbytes": 0, "dpkts": 0, "dur": null, "proto": "TCP", "sbytes": 74, "scope": "root", "spkts": 1, "subtype": "alert"}
```

**anomaly**

```jsonl

```

**dns**

```jsonl

```

**fileinfo**

```jsonl

```

**flow**

```jsonl
{"age": 0, "dbytes": 54, "dpkts": 1, "dur": 6.5e-05, "proto": "TCP", "run": "R101", "sbytes": 60, "spkts": 1}
{"age": 0, "dbytes": 54, "dpkts": 1, "dur": 6e-06, "proto": "TCP", "run": "R102", "sbytes": 74, "spkts": 1}
```

**http**

```jsonl

```

**mdns**

```jsonl

```

**snmp**

```jsonl

```

**ssh**

```jsonl

```

**stats**

```jsonl

```

**tftp**

```jsonl

```

**tls**

```jsonl

```

**wazuh/sshd**

```jsonl
{"dbytes": null, "dpkts": null, "dur": null, "proto": null, "sbytes": null, "scope": "data", "spkts": null, "subtype": "wazuh/sshd"}
{"dbytes": null, "dpkts": null, "dur": null, "proto": null, "sbytes": null, "scope": "data", "spkts": null, "subtype": "wazuh/sshd"}
```

**wazuh/suricata**

```jsonl
{"dbytes": "0", "dpkts": "0", "dur": null, "proto": "TCP", "sbytes": "60", "scope": "data", "spkts": "1", "subtype": "wazuh/suricata"}
{"dbytes": "0", "dpkts": "0", "dur": null, "proto": "TCP", "sbytes": "74", "scope": "data", "spkts": "1", "subtype": "wazuh/suricata"}
```

## 10. Feature Compatibility Matrix

`E.` chỉ EVE gốc, `W.` chỉ alert Wazuh đã phát. `W.data.*` là bản trường decoder, tùy subtype. Các giá trị EXACT và DERIVABLE dưới đây nói về mức field đã xác minh hoặc phép biến đổi trong archive. `UNVERIFIED` cho biết vẫn thiếu bảo chứng liên producer. `MISSING` là thiếu nguồn đầu vào trong archive đánh giá. `INCOMPATIBLE` cho biết có đại diện khác ngữ nghĩa hoặc đơn vị mẫu. Phép chiếu được thử dưới đây nhằm đo overlap/shift, xuất artifact chỉ sau khi qua gate tương ứng.

| UNSW field | EVE/Wazuh path và biến đổi | Status, ngữ nghĩa và thời điểm có thể dùng |
|---|---|---|
| `id` | E.`flow_id` / W.`id` là namespace riêng | INCOMPATIBLE. ID dòng reset, metadata-only |
| `proto` | E.`proto`, W.`data.proto` ở alert Suricata, lowercase và enum có `OTHER` | EXACT cho nhóm TCP/UDP/ICMP đã quan sát và đã kiểm IP version khi cần; các tên hiếm cần allowlist/canonical map. Có khi nhận event. Wazuh SSH thiếu trường |
| `dur` | E.`flow.end` − E.`flow.start`, giây có phần lẻ. E.`flow.age` chỉ có độ phân giải nguyên | DERIVABLE O(1) cho EVE flow đã emit; UNVERIFIED về cùng timeout/capture với UNSW. Wazuh alert không có cặp thời điểm flow hoàn tất |
| `spkts` | E.`flow.pkts_toserver` | UNVERIFIED parity xuyên nguồn. Packet hướng src→dst của UNSW và client→server của EVE. Cần xác nhận hướng/flow boundary cùng PCAP. Wazuh `data.flow.pkts_toserver` là counter khi alert, INCOMPATIBLE cho completed flow |
| `dpkts` | E.`flow.pkts_toclient` | UNVERIFIED parity tương tự cho dst→src. Wazuh `data.flow.pkts_toclient` là counter khi alert |
| `sbytes` | E.`flow.bytes_toserver` | UNVERIFIED parity byte accounting, link/capture/bypass khác nhau. OISF cộng `pktlen`; không biết exporter UNSW split đã cộng ở lớp nào. Wazuh `data.flow.bytes_toserver` là counter giữa flow |
| `dbytes` | E.`flow.bytes_toclient` | UNVERIFIED parity tương tự cho hướng dst→src; Wazuh `data.flow.bytes_toclient` là counter khi alert |
| `service` | E.`app_proto`, E.`http`/`tls`/`ssh`, W.`data.app_proto` nếu có | INCOMPATIBLE để copy. Cần bảng dịch có `unknown`, parser provenance và tương đương quan sát theo flow. Dấu `-` public được giữ giá trị danh mục |
| `state` | E.`flow.state` hoặc E.`tcp.state`, W.`data.flow.state` nếu có | INCOMPATIBLE. Enum Argus có FIN/INT/CON và theo giao thức, Suricata có state vòng đời và TCP state khác |
| `rate` | Từ E.`flow.*` và `dur` | UNVERIFIED công thức producer. Có thể derive O(1) một rate **mới** pps từ `(n−1)/dur` khi `dur>0`, tách `dur=0`. Không dùng lại tên feature UNSW nếu chưa qua parity |
| `sttl` | TTL hướng đi, ứng viên netflow TTL provenance chưa có trong raw | MISSING. `ip_v` là IP version, không phải TTL; min/max TTL từ schema khác không mặc nhiên đúng cách chọn TTL |
| `dttl` | TTL hướng về, schema tương tự | MISSING, cùng caveat |
| `sload` | E.`flow.bytes_toserver` + duration và packet count | UNVERIFIED. `8*bytes/dur` là feature mới bps, phép kiểm mục 6 cho biết mức khớp public. Cần direction active time/scope và producer parity |
| `dload` | E.`flow.bytes_toclient` + duration và packet count | UNVERIFIED tương tự cho dst→src |
| `sloss` | Dynamic packet history, `fileinfo.gaps` chỉ file transaction | MISSING packet retransmission/drop cùng nghĩa trong raw flow. Không dùng counters sensor-wide `stats` thay |
| `dloss` | Dynamic packet history chiều ngược | MISSING |
| `sinpkt` | Cần timestamp packet hướng đi | MISSING. Millisecond, cần tổng khoảng cách và số khoảng cách trong flow, không đồng nhất với `dur/spkts` của hai chiều |
| `dinpkt` | Cần timestamp packet hướng về | MISSING, ms |
| `sjit` | Chuỗi packet hướng đi | MISSING, ms; cần định nghĩa active/idle và estimator Argus |
| `djit` | Chuỗi packet hướng về | MISSING, ms; cần cùng định nghĩa estimator |
| `swin` | Cần TCP advertised window chiều đi | MISSING. Header 16-bit, window scale và cách chọn packet cần xác minh |
| `dwin` | Cần TCP advertised window chiều về | MISSING |
| `stcpb` | Cần TCP sequence base chiều đi | MISSING. Số nguyên 32-bit, feature fingerprint nên bỏ |
| `dtcpb` | Cần TCP sequence base chiều về | MISSING, cùng lý do |
| `tcprtt` | Cần timestamps SYN, SYN-ACK, ACK | MISSING. `tcp.tcp_flags*` tổng hợp không có timestamps để suy RTT |
| `synack` | Timestamp SYN-ACK trừ SYN | MISSING. Chênh lệch setup, giây theo đơn vị elapsed Argus, cần xác minh exporter cụ thể |
| `ackdat` | Timestamp ACK trừ SYN-ACK | MISSING, tương tự |
| `smean` | Tổng byte E.`flow.bytes_toserver` / E.`flow.pkts_toserver` khi >0 | DERIVABLE một mean byte/packet mới, O(1); thử `round` trong public ở mục 6. UNVERIFIED parity byte accounting và cách làm tròn, packet count 0 là unsupported cho ratio |
| `dmean` | Tương tự từ E.`flow.bytes_toclient` / `pkts_toclient` | DERIVABLE feature mới, cùng caveat |
| `trans_depth` | E.`tx_id` trên HTTP transaction (nếu có) / W.`data.http.*` | INCOMPATIBLE. ID nội bộ giao dịch không chứng minh pipeline depth HTTP của UNSW. Join flow + transaction không đủ để sao chép định nghĩa |
| `response_body_len` | E.`http.length`/W.`data.http.length` trên transaction; E.`fileinfo.size` trên file | INCOMPATIBLE khi ánh xạ trực tiếp. UNSW metadata mô tả response body không nén, byte, trong khi EVE length đi theo transaction và body/file scope cần xác minh HTTP version, dechunk, compression và aggregation |
| `ct_srv_src` | Đếm theo `(app_proto, src_ip)` trong 100 flow theo timestamp phù hợp | UNVERIFIED parity, chỉ có thể derivate biến mới với deque 100 + counter O(100 keys), và cần biết capture boundaries/time sort/service map |
| `ct_state_ttl` | Cần state và TTL directions, binning/timing gốc | MISSING TTL và INCOMPATIBLE state, binning UNKNOWN |
| `ct_dst_ltm` | Đếm theo `dest_ip` trong 100 connection | UNVERIFIED window/public semantics. Biến mới có thể deque + counter sau emit |
| `ct_src_dport_ltm` | Đếm theo `(src_ip,dest_port)` trong 100 connection | UNVERIFIED window và port missing. Bỏ row khỏi counter có cổng không áp dụng, nếu một hợp đồng mới được duyệt |
| `ct_dst_sport_ltm` | Đếm theo `(dest_ip,src_port)` trong 100 connection | UNVERIFIED window và port missing |
| `ct_dst_src_ltm` | Đếm theo `(dest_ip,src_ip)` trong 100 connection | UNVERIFIED window và direction |
| `is_ftp_login` | Cần FTP control/session success trong telemetry cùng flow | MISSING tại flow archive; Wazuh SSH login là ứng dụng khác. Giá trị public ngoài 0/1 được đo ở mục 6 |
| `ct_ftp_cmd` | Cần FTP command records và rule grouping, `ftp.command` được probe | MISSING tại flow archive; không dùng zero cho collector thiếu dữ liệu FTP |
| `ct_flw_http_mthd` | E.`http.http_method` trên transaction, W.`data.http.http_method` ở alert nếu thấy | UNVERIFIED để tái tạo count flow UNSW; cần cửa sổ/dedup transaction và coverage HTTP. Có thể derive một feature HTTP riêng theo causal history, không cần cho v0 |
| `ct_src_ltm` | Đếm theo `src_ip` trong 100 connection | UNVERIFIED parity window và current inclusion/tie-break |
| `ct_srv_dst` | Đếm theo `(app_proto,dest_ip)` trong 100 connection | UNVERIFIED parity window, service và direction |
| `is_sm_ips_ports` | E.`src_ip == dest_ip and src_port == dest_port` khi đủ 4 trường hợp lệ; W.`data.*` ở alert Suricata có thể parse cổng | DERIVABLE O(1) trên flow với cổng. Không chấm khi ICMP/thiếu cổng. Bỏ khỏi v0 vì hiếm và proxy topology |
| `attack_cat` | Local `ground_truth.csv.scenario` hoặc Wazuh rule category khác taxonomy | INCOMPATIBLE; target public |
| `label` | Local annotation episode; `rule.level`, `alert.severity` là rule signal | MISSING ở cấp flow/alert cho ground truth local. Target public |

Các mục chỉ có trong metadata gốc `srcip`, `sport`, `dstip`, `dsport`, `Stime`, `Ltime` đối chiếu với EVE `src_ip`, `src_port`, `dest_ip`, `dest_port`, `flow.start`, `flow.end`, nhưng chúng vắng ở cả hai feature CSV. `flow_id` không thay cho khóa tuple/capture; không suy lại các trường đó từ `id`. Hướng và bộ đếm tham khảo nguồn producer, phiên bản đang chạy tại lab chưa được xác minh. [Argus ra(1)](https://openargus.org/oldsite/man/man1/ra.1.pdf#page=5), [tài liệu EVE OISF](https://docs.suricata.io/en/suricata-8.0.3/output/eve/eve-json-format.html), [mã EVE flow](https://doxygen.openinfosecfoundation.org/output-json-flow_8c_source.html), [mã đếm flow OISF](https://github.com/OISF/suricata/blob/main/src/flow.c).

**VERIFIED coverage raw.** So `có giá trị` theo path với N từng subtype. Cột `pkt4_typed` yêu cầu proto string, cặp timestamp có offset và `end≥start`, packet hai chiều int không âm. Cột `flow6_typed` thêm byte int không âm. Inference gate còn yêu cầu subtype `flow`; coverage schema chưa xác nhận parity producer.

| Subtype | N | proto | flow.start | flow.end | flow.pkts_toserver | flow.pkts_toclient | flow.bytes_toserver | flow.bytes_toclient | pkt4_typed | flow6_typed | all_ip_and_port |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| alert | 145 | 145 (100.00%) | 145 (100.00%) | 0 (0.00%) | 145 (100.00%) | 145 (100.00%) | 145 (100.00%) | 145 (100.00%) | 0 (0.00%) | 0 (0.00%) | 141 (97.24%) |
| anomaly | 12 | 12 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 12 (100.00%) |
| dns | 6 | 6 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 6 (100.00%) |
| fileinfo | 37 | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 37 (100.00%) |
| flow | 125,628 | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,623 (99.996%) |
| http | 37 | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 37 (100.00%) |
| mdns | 23 | 23 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 23 (100.00%) |
| snmp | 10 | 10 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 10 (100.00%) |
| ssh | 66 | 66 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 66 (100.00%) |
| stats | 663 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| tftp | 13 | 13 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 13 (100.00%) |
| tls | 38 | 38 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 38 (100.00%) |
| wazuh/sshd | 788 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| wazuh/suricata | 146 | 146 (100.00%) | 146 (100.00%) | 0 (0.00%) | 146 (100.00%) | 146 (100.00%) | 146 (100.00%) | 146 (100.00%) | 0 (0.00%) | 0 (0.00%) | 142 (97.26%) |

| Subtype | N | app_proto | flow.age | flow.state | tcp.tcp_flags | http.http_method | http.length | ftp.command | ttl | sttl | dttl | tcp.rtt |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| alert | 145 | 70 (48.28%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 37 (25.52%) | 37 (25.52%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| fileinfo | 37 | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| flow | 125,628 | 745 (0.59%) | 125,628 (100.00%) | 125,628 (100.00%) | 125,024 (99.52%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| http | 37 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 37 (100.00%) | 37 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| wazuh/sshd | 788 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| wazuh/suricata | 146 | 70 (47.95%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 37 (25.34%) | 37 (25.34%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |

Các probe `tcp.src_win`, `tcp.dest_win` và `ftp.completion_code` không có giá trị ở raw. Cột `all_ip_and_port` là coverage đầu vào cho `is_sm_ips_ports`, biến excluded khỏi v0. Kiểu raw của Wazuh alert Suricata cho counter là: flow.bytes_toclient:str=146, flow.bytes_toserver:str=146, flow.pkts_toclient:str=146, flow.pkts_toserver:str=146. Trong Wazuh SSH: data.dstuser=724, data.srcip=720, data.srcport=534. Route exact report: EVE flow có đủ schema v0 để replay, Wazuh alert không đủ schema flow. Khả năng log live hiện tại chưa được đo.

### Phân bố public và local

**VERIFIED/ESTIMATED** So descriptive distributions, không dùng giá trị public để fit vào local. Các phép chiếu thống kê ghép nominal field meanings, chưa xác nhận parity producer. `declared_test` = Train*, `declared_train` = Test*, hậu tố `_y0`/`_y1` chỉ public. Local all gồm flow typed; eligible dùng `[start,collect_end)` theo timestamp emit chỉ với manifest có mốc đầy đủ (R105 loại khỏi eligible). Mỗi số protocol, zero ghi exact. P50/p95 lấy reservoir, hệ thời gian giây.

| Scope | N | TCP | UDP | ICMP | Proto khác | dpkts=0 | dur=0 | dur p50/p95 | spkts p50/p95 | dpkts p50/p95 | sbytes p50/p95 | dbytes p50/p95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| declared_test | 175,341 | 79,946 (45.59%) | 63,283 (36.09%) | 15 (0.009%) | 32,097 (18.31%) | 84,282 (48.07%) | 2,657 (1.52%) | 0.001084 / 3.166905 | 2 / 62 | 2 / 62 | 424 / 13,558 | 162 / 40,901 |
| declared_train | 82,332 | 43,095 (52.34%) | 29,418 (35.73%) | 0 (0.00%) | 9,819 (11.93%) | 36,006 (43.73%) | 950 (1.15%) | 0.013672 / 2.223076 | 6 / 54 | 2 / 50 | 534 / 11,228 | 178 / 30,622 |
| declared_test_y0 | 56,000 | 39,121 (69.86%) | 13,922 (24.86%) | 15 (0.03%) | 2,942 (5.25%) | 6,656 (11.89%) | 2,630 (4.70%) | 0.034872 / 2.390953 | 12 / 108 | 10 / 114 | 1,470 / 19,618 | 956 / 63,516 |
| declared_test_y1 | 119,341 | 40,825 (34.21%) | 49,361 (41.36%) | 0 (0.00%) | 29,155 (24.43%) | 77,626 (65.05%) | 27 (0.02%) | 9e-06 / 3.099121 | 2 / 34 | 0 / 22 | 200 / 9,651 | 0 / 3,754 |
| declared_train_y0 | 37,000 | 27,848 (75.26%) | 8,097 (21.88%) | 0 (0.00%) | 1,055 (2.85%) | 6,193 (16.74%) | 913 (2.47%) | 0.21729 / 2.373921 | 10 / 84 | 8 / 86 | 978 / 17,802 | 354 / 46,036 |
| declared_train_y1 | 45,332 | 15,247 (33.63%) | 21,321 (47.03%) | 0 (0.00%) | 8,764 (19.33%) | 29,813 (65.77%) | 37 (0.08%) | 1e-05 / 2.581975 | 2 / 30 | 0 / 24 | 200 / 6,806 | 0 / 4,342 |
| local_all | 125,628 | 125,024 (99.52%) | 599 (0.48%) | 0 (0.00%) | 5 (0.004%) | 534 (0.43%) | 419 (0.33%) | 8e-06 / 2.7e-05 | 1 / 1 | 1 / 1 | 74 / 74 | 54 / 54 |
| local_R102 | 123,837 | 123,833 (99.997%) | 2 (0.002%) | 0 (0.00%) | 2 (0.002%) | 4 (0.003%) | 4 (0.003%) | 8e-06 / 2.6e-05 | 1 / 1 | 1 / 1 | 74 / 74 | 54 / 54 |
| local_without_R102 | 1,791 | 1,191 (66.50%) | 597 (33.33%) | 0 (0.00%) | 3 (0.17%) | 530 (29.59%) | 415 (23.17%) | 2e-05 / 0.019644 | 1 / 8 | 1 / 5 | 60 / 1,673 | 54 / 2,552 |
| local_eligible | 109,544 | 108,942 (99.45%) | 597 (0.54%) | 0 (0.00%) | 5 (0.005%) | 531 (0.48%) | 418 (0.38%) | 8e-06 / 2.6e-05 | 1 / 1 | 1 / 1 | 74 / 74 | 54 / 54 |
| local_eligible_R102 | 107,782 | 107,778 (99.996%) | 2 (0.002%) | 0 (0.00%) | 2 (0.002%) | 4 (0.004%) | 4 (0.004%) | 8e-06 / 2.5e-05 | 1 / 1 | 1 / 1 | 74 / 74 | 54 / 54 |
| local_eligible_without_R102 | 1,762 | 1,164 (66.06%) | 595 (33.77%) | 0 (0.00%) | 3 (0.17%) | 527 (29.91%) | 414 (23.50%) | 2e-05 / 0.019212 | 1 / 8 | 1 / 5 | 60 / 1,673 | 54 / 2,552 |

**Khoảng cách TV** `0.5 × Σ|p−q|` (0 giống nhau, 1 không giao). Dùng histogram exact với các bin chung `≤bound`/overflow; proto dùng enum lowercase đầy đủ. Giá trị này đo shift marginal, chưa đo shift có điều kiện theo lớp. Biên duration (s): 0, 1e-06, 1e-05, 0.0001, 0.001, 0.01, 0.1, 1, 10, 100, 1000; packet: 0, 1, 2, 3, 5, 10, 100, 1000; byte: 0, 64, 128, 256, 512, 1024, 4096, 65536, 1048576.

| Scope A | Scope B | Proto TV | Dur TV | Spkts TV | Dpkts TV | Sbytes TV | Dbytes TV |
| --- | --- | --- | --- | --- | --- | --- | --- |
| declared_test | declared_train | 0.0677 | 0.0998 | 0.0612 | 0.0578 | 0.0692 | 0.0644 |
| declared_test | local_all | 0.5393 | 0.5682 | 0.9807 | 0.9945 | 0.7397 | 0.9939 |
| declared_test | local_R102 | 0.5440 | 0.5735 | 0.9832 | 0.9999 | 0.7526 | 0.9999 |
| declared_test | local_without_R102 | 0.2107 | 0.6626 | 0.8228 | 0.6361 | 0.7253 | 0.6087 |
| declared_train | local_all | 0.4718 | 0.5968 | 0.9856 | 0.9945 | 0.7245 | 0.9939 |
| declared_train | local_without_R102 | 0.1432 | 0.6355 | 0.8279 | 0.6394 | 0.7305 | 0.5913 |
| local_R102 | local_without_R102 | 0.3350 | 0.3933 | 0.1725 | 0.3785 | 0.9034 | 0.4215 |
| declared_test | local_eligible | 0.5386 | 0.5673 | 0.9806 | 0.9939 | 0.7380 | 0.9932 |
| declared_test | local_eligible_without_R102 | 0.2064 | 0.6665 | 0.8313 | 0.6369 | 0.7350 | 0.6103 |
| local_all | local_eligible | 0.0007 | 0.0340 | 0.0002 | 0.0007 | 0.0017 | 0.0007 |

**R102.** 123,837/125,628 (98.57%) typed flow raw; trong cửa sổ đủ mốc còn 107,782/109,544 (98.39%). Bảng theo run tách cả ngoài cửa sổ. `attacker→target`/`target→attacker` là cặp role theo manifest, chưa là nhãn event và chưa xác nhận hướng flow khớp exporter khác. `flow.age=0` dù `end−start>0` ở 125,152 flow raw, độ lệch tuyệt đối ≥1 s ở 0. Dùng timestamp delta thay age.

| Run | Flows | Before | Episode | Tail | After collect | Post-end unknown | Proto | Dur p50 | Dur p95 | Dpkts=0 | Attacker→target | Target→attacker | Khác/thiếu |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R101 | 1,025 | 0 | 0 | 1,025 | 0 | 0 | tcp=1,025 | 2.4e-05 | 8e-05 | 0 | 1,025 | 0 | 0 |
| R102 | 123,837 | 0 | 95,562 | 12,220 | 16,055 | 0 | ipv6-icmp=2, tcp=123,833, udp=2 | 8e-06 | 2.6e-05 | 4 | 123,833 | 0 | 4 |
| R103 | 5 | 0 | 5 | 0 | 0 | 0 | tcp=5 | 2.2e-05 | 2.5e-05 | 0 | 5 | 0 | 0 |
| R104 | 596 | 0 | 596 | 0 | 0 | 0 | tcp=1, udp=595 | 0 | 5.7e-05 | 524 | 595 | 0 | 1 |
| R105 | 27 | 0 | 0 | 0 | 0 | 27 | tcp=25, udp=2 | 0.000727 | 0.047797 | 3 | 27 | 0 | 0 |
| R201 | 6 | 0 | 0 | 6 | 0 | 0 | tcp=6 | 16.192862 | 16.235174 | 0 | 6 | 0 | 0 |
| R202 | 10 | 1 | 0 | 9 | 0 | 0 | tcp=10 | 8.070003 | 20.250493 | 0 | 9 | 0 | 1 |
| R203 | 17 | 1 | 8 | 8 | 0 | 0 | tcp=17 | 16.232674 | 22.207233 | 0 | 16 | 0 | 1 |
| R204 | 21 | 0 | 5 | 16 | 0 | 0 | tcp=21 | 20.19664 | 22.260351 | 0 | 21 | 0 | 0 |
| R205 | 5 | 0 | 0 | 5 | 0 | 0 | tcp=5 | 4.280105 | 6.123666 | 0 | 5 | 0 | 0 |
| R301 | 8 | 0 | 2 | 6 | 0 | 0 | tcp=8 | 0.005673 | 0.008126 | 0 | 0 | 8 | 0 |
| R302 | 8 | 0 | 2 | 6 | 0 | 0 | ipv6-icmp=1, tcp=7 | 0.005381 | 0.011689 | 1 | 0 | 7 | 1 |
| R303 | 7 | 0 | 3 | 4 | 0 | 0 | tcp=7 | 0.006258 | 0.007505 | 0 | 0 | 7 | 0 |
| R304 | 8 | 0 | 1 | 7 | 0 | 0 | tcp=8 | 0.004474 | 0.004881 | 0 | 0 | 8 | 0 |
| R305 | 7 | 0 | 4 | 3 | 0 | 0 | tcp=7 | 0.004948 | 0.005724 | 0 | 0 | 7 | 0 |
| R401 | 8 | 0 | 5 | 3 | 0 | 0 | tcp=8 | 0.020053 | 0.039242 | 0 | 0 | 8 | 0 |
| R402 | 7 | 0 | 5 | 2 | 0 | 0 | tcp=7 | 0.019489 | 0.021693 | 0 | 0 | 7 | 0 |
| R403 | 7 | 0 | 6 | 1 | 0 | 0 | tcp=7 | 0.019644 | 0.020679 | 0 | 0 | 7 | 0 |
| R404 | 11 | 0 | 6 | 5 | 0 | 0 | ipv6-icmp=2, tcp=9 | 0.019769 | 0.026628 | 2 | 0 | 9 | 2 |
| R405 | 8 | 0 | 7 | 1 | 0 | 0 | tcp=8 | 0.019327 | 0.028253 | 0 | 0 | 8 | 0 |

**INFERRED** R102 vừa làm lệch tỷ trọng giao thức vừa làm lệch duration/counters; báo cả all, eligible và không R102 khi đánh giá pipeline. Chênh lệch còn phản ánh generator, lab, flow timeouts, hướng và byte accounting. Không suy ra model calibration, class prior hoặc FPR local khi không có nhãn flow local.

**Ảnh hưởng của R102 lên quyết định.** Bỏ R102 làm TV giao thức giữa Train* và local giảm từ 0,5393 xuống 0,2107, nhưng TV thời lượng tăng từ 0,5682 lên 0,6626. Tỷ lệ flow không có packet chiều về tăng từ 0,43% lên 29,59%, so với 48,07% ở Train*. Tức là loại R102 giảm lệch thành phần giao thức, trong khi chênh lệch timing vẫn lớn. Giữ cả hai lát cắt trong replay. Các thống kê này mô tả toàn bộ lưu lượng quan sát được. Cần nhãn flow local để đo shift theo từng lớp.

## 11. Split Feasibility & Proposed Split

**VERIFIED overlap.** `raw_all` hash cell CSV nguyên văn có ID và 2 target; `raw_without_id` bỏ ID, giữ target; `typed42_X` bỏ ID và cả hai target, parse int/float64, sạch khoảng trắng và lowercase enum. `flow6_X` sử dụng `proto,dur,spkts,dpkts,sbytes,dbytes`; `pkt4_X` bỏ hai cột byte. `proto_X` là baseline chỉ giao thức. `model_*` map proto về TCP/UDP/ICMP/OTHER và cast `log1p` của numeric không âm sang float32 trước scaler; sau khi fit cần chạy lại check trên feature chính xác đã serialize. BLAKE2b-128 với domain cố định từng projection; exact profile có xác suất digest collision không đáng kể. Số bản lặp dư là `N−distinct`; “shared” tính số dòng có key xuất hiện ở cả hai tệp, dùng N split làm mẫu số.

| Projection | D | Unique Train* | Unique Test* | Dòng lặp dư Train* | Dòng lặp dư Test* | Key chung | Dòng Train* shared | Dòng Test* shared |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| flow6_X | 6 | 82,508 | 43,516 | 92,833 | 38,816 | 2,194 | 74,867 (42.70%) | 35,512 (43.13%) |
| pkt4_X | 4 | 77,887 | 40,994 | 97,454 | 41,338 | 1,921 | 80,004 (45.63%) | 38,107 (46.28%) |
| proto_X | 1 | 133 | 131 | 175,208 | 82,201 | 131 | 175,325 (99.991%) | 82,332 (100.00%) |
| raw_all | 45 | 175,341 | 82,332 | 0 | 0 | 0 | 0 (0.00%) | 0 (0.00%) |
| raw_without_id | 44 | 107,740 | 55,945 | 67,601 | 26,387 | 940 | 8,421 (4.80%) | 4,247 (5.16%) |
| typed42_X | 42 | 101,040 | 53,946 | 74,301 | 28,386 | 1,302 | 10,279 (5.86%) | 8,541 (10.37%) |
| model_flow6_X | 6 | 81,980 | 43,268 | 93,361 | 39,064 | 2,055 | 84,119 (47.97%) | 36,474 (44.30%) |
| model_pkt4_X | 4 | 77,334 | 40,722 | 98,007 | 41,610 | 1,757 | 89,486 (51.04%) | 39,606 (48.11%) |

Một key conflict có nhiều nhãn trong một tập hoặc hợp hai tập. Số dòng conflict tính tất cả dòng thuộc key. “Shared any” cho biết có cặp có nhãn khác nhau giữa hai split, có thể đồng thời có nhãn giống nhau; “Disjoint” nghĩa hai tập nhãn của key không giao. `raw_all`/`raw_without_id` chứa target nên conflict=0 theo thiết kế.

| Projection | Train binary key | Train binary row | Test binary key | Test binary row | Binary any global | Binary shared any | Binary shared disjoint | Train cat key | Test cat key | Cat any global | Cat shared any | Cat shared disjoint |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| flow6_X | 282 | 6,991 | 118 | 2,965 | 538 | 348 | 180 | 1,348 | 520 | 1,874 | 674 | 336 |
| pkt4_X | 87 | 51,126 | 58 | 24,583 | 212 | 136 | 97 | 1,008 | 427 | 1,395 | 393 | 218 |
| proto_X | 3 | 145,824 | 3 | 73,189 | 3 | 3 | 0 | 129 | 129 | 129 | 129 | 0 |
| raw_all | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| raw_without_id | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| typed42_X | 229 | 940 | 6 | 14 | 414 | 279 | 179 | 1,772 | 575 | 2,445 | 548 | 425 |
| model_flow6_X | 286 | 7,177 | 119 | 2,978 | 547 | 354 | 184 | 898 | 289 | 1,294 | 536 | 304 |
| model_pkt4_X | 96 | 75,145 | 66 | 30,635 | 222 | 145 | 97 | 537 | 180 | 792 | 236 | 182 |

**Dry run tách theo feature key**. Khóa Test*. Bỏ key X trùng Test* khỏi nguồn Train*, quarantine key có nhãn nhị phân mâu thuẫn trong Train*, hash group seed 6179 chia khoảng 85/15. Đếm giữ nguyên multiplicity để audit support. Các tập loại ra chỉ hiển thị số lượng; no fit. Không coi việc key giống nhau là chứng cứ cùng gói tin hoặc cùng capture.

| Projection | Partition | Groups | Rows | Normal | Attack | Category counts |
| --- | --- | --- | --- | --- | --- | --- |
| typed42_X | train | 84,624 | 140,405 | 45,918 | 94,487 | Analysis=1,548, Backdoor=1,247, DoS=9,989, Exploits=27,728, Fuzzers=14,683, Generic=31,410, Normal=45,918, Reconnaissance=6,837, Shellcode=935, Worms=110 |
| typed42_X | train_quarantined_binary_conflict | 131 | 429 | 215 | 214 | Fuzzers=214, Normal=215 |
| typed42_X | train_removed_test_X_overlap | 1,302 | 10,279 | 1,739 | 8,540 | Analysis=178, Backdoor=285, DoS=402, Exploits=775, Fuzzers=691, Generic=3,774, Normal=1,739, Reconnaissance=2,411, Shellcode=23, Worms=1 |
| typed42_X | validation | 14,983 | 24,228 | 8,128 | 16,100 | Analysis=274, Backdoor=214, DoS=1,873, Exploits=4,890, Fuzzers=2,596, Generic=4,816, Normal=8,128, Reconnaissance=1,243, Shellcode=175, Worms=19 |
| flow6_X | train | 68,218 | 85,555 | 36,497 | 49,058 | Analysis=990, Backdoor=759, DoS=6,056, Exploits=22,547, Fuzzers=12,069, Generic=660, Normal=36,497, Reconnaissance=5,137, Shellcode=738, Worms=102 |
| flow6_X | train_quarantined_binary_conflict | 155 | 404 | 176 | 228 | DoS=11, Exploits=17, Fuzzers=143, Generic=8, Normal=176, Reconnaissance=9, Shellcode=40 |
| flow6_X | train_removed_test_X_overlap | 2,194 | 74,867 | 12,957 | 61,910 | Analysis=876, Backdoor=863, DoS=5,266, Exploits=7,080, Fuzzers=3,873, Generic=39,234, Normal=12,957, Reconnaissance=4,488, Shellcode=223, Worms=7 |
| flow6_X | validation | 11,941 | 14,515 | 6,370 | 8,145 | Analysis=134, Backdoor=124, DoS=931, Exploits=3,749, Fuzzers=2,099, Generic=98, Normal=6,370, Reconnaissance=857, Shellcode=132, Worms=21 |
| pkt4_X | train | 64,634 | 81,486 | 34,770 | 46,716 | Analysis=954, Backdoor=761, DoS=5,839, Exploits=22,045, Fuzzers=10,959, Generic=573, Normal=34,770, Reconnaissance=5,011, Shellcode=477, Worms=97 |
| pkt4_X | train_quarantined_binary_conflict | 52 | 112 | 54 | 58 | DoS=3, Exploits=9, Fuzzers=21, Normal=54, Reconnaissance=22, Shellcode=3 |
| pkt4_X | train_removed_test_X_overlap | 1,921 | 80,004 | 15,266 | 64,738 | Analysis=890, Backdoor=879, DoS=5,548, Exploits=7,539, Fuzzers=5,341, Generic=39,344, Normal=15,266, Reconnaissance=4,600, Shellcode=581, Worms=16 |
| pkt4_X | validation | 11,280 | 13,739 | 5,910 | 7,829 | Analysis=156, Backdoor=106, DoS=874, Exploits=3,800, Fuzzers=1,863, Generic=83, Normal=5,910, Reconnaissance=858, Shellcode=72, Worms=17 |
| model_pkt4_X | train | 64,138 | 72,706 | 34,529 | 38,177 | Analysis=533, Backdoor=410, DoS=2,915, Exploits=18,249, Fuzzers=10,518, Generic=483, Normal=34,529, Reconnaissance=4,499, Shellcode=476, Worms=94 |
| model_pkt4_X | train_quarantined_binary_conflict | 52 | 112 | 54 | 58 | DoS=3, Exploits=9, Fuzzers=21, Normal=54, Reconnaissance=22, Shellcode=3 |
| model_pkt4_X | train_removed_test_X_overlap | 1,757 | 89,486 | 15,322 | 74,164 | Analysis=1,354, Backdoor=1,271, DoS=8,777, Exploits=11,739, Fuzzers=5,818, Generic=39,440, Normal=15,322, Reconnaissance=5,168, Shellcode=581, Worms=16 |
| model_pkt4_X | validation | 11,387 | 13,037 | 6,095 | 6,942 | Analysis=113, Backdoor=65, DoS=569, Exploits=3,396, Fuzzers=1,827, Generic=77, Normal=6,095, Reconnaissance=802, Shellcode=73, Worms=20 |
| model_flow6_X | train | 67,772 | 77,127 | 36,453 | 40,674 | Analysis=571, Backdoor=423, DoS=3,229, Exploits=18,811, Fuzzers=11,632, Generic=579, Normal=36,453, Reconnaissance=4,599, Shellcode=728, Worms=102 |
| model_flow6_X | train_quarantined_binary_conflict | 157 | 447 | 180 | 267 | Analysis=1, Backdoor=2, DoS=21, Exploits=38, Fuzzers=145, Generic=8, Normal=180, Reconnaissance=12, Shellcode=40 |
| model_flow6_X | train_removed_test_X_overlap | 2,055 | 84,119 | 13,011 | 71,108 | Analysis=1,335, Backdoor=1,242, DoS=8,427, Exploits=11,169, Fuzzers=4,338, Generic=39,323, Normal=13,011, Reconnaissance=5,044, Shellcode=223, Worms=7 |
| model_flow6_X | validation | 11,996 | 13,648 | 6,356 | 7,292 | Analysis=93, Backdoor=79, DoS=587, Exploits=3,375, Fuzzers=2,069, Generic=90, Normal=6,356, Reconnaissance=836, Shellcode=142, Worms=21 |

| Projection | Locked Test* slice | Rows | Normal | Attack | Category counts |
| --- | --- | --- | --- | --- | --- |
| typed42_X | shared_X | 8,541 | 1,472 | 7,069 | Analysis=125, Backdoor=4, DoS=2,004, Exploits=1,802, Fuzzers=261, Generic=1,722, Normal=1,472, Reconnaissance=1,138, Shellcode=13 |
| typed42_X | unseen_X | 73,791 | 35,528 | 38,263 | Analysis=552, Backdoor=579, DoS=2,085, Exploits=9,330, Fuzzers=5,801, Generic=17,149, Normal=35,528, Reconnaissance=2,358, Shellcode=365, Worms=44 |
| model_pkt4_X | shared_X | 39,606 | 10,360 | 29,246 | Analysis=583, Backdoor=468, DoS=2,797, Exploits=3,081, Fuzzers=2,196, Generic=18,305, Normal=10,360, Reconnaissance=1,622, Shellcode=188, Worms=6 |
| model_pkt4_X | unseen_X | 42,726 | 26,640 | 16,086 | Analysis=94, Backdoor=115, DoS=1,292, Exploits=8,051, Fuzzers=3,866, Generic=566, Normal=26,640, Reconnaissance=1,874, Shellcode=190, Worms=38 |
| model_flow6_X | shared_X | 36,474 | 8,799 | 27,675 | Analysis=507, Backdoor=386, DoS=2,607, Exploits=2,758, Fuzzers=1,617, Generic=18,119, Normal=8,799, Reconnaissance=1,579, Shellcode=99, Worms=3 |
| model_flow6_X | unseen_X | 45,858 | 28,201 | 17,657 | Analysis=170, Backdoor=197, DoS=1,482, Exploits=8,374, Fuzzers=4,445, Generic=752, Normal=28,201, Reconnaissance=1,917, Shellcode=279, Worms=41 |

**Ảnh hưởng của feature set lên quyết định.** `raw_all` có 0 key chung, bỏ ID nhưng giữ target thì 4.247 dòng Test* khớp, bỏ cả target thì X42 có 8.541 dòng khớp. Với `model_pkt4_X`, 66 key ở Test* có cả hai nhãn, bao phủ 30.635 dòng. Vector này bỏ nhiều thông tin nên cùng giá trị ở hai flow có thể là thật; số dòng conflict không phải số nhãn sai. Khi purge theo key `model_pkt4_X`, giữ 72.706 dòng train và 13.037 validation trong dry run. Test* unseen còn 42.726 dòng, chỉ còn 566 `Generic` trong 18.871 dòng `Generic` của Test* gốc. Vì vậy metric unseen và metric benchmark toàn bộ có cơ cấu lớp khác nhau; báo cả hai kèm support.

Quy trình sau audit nếu xác minh được nguồn tệp: khóa Test* theo checksum và tách hai slice `shared-X`/`unseen-X`. Dùng Train* làm nguồn duy nhất để chọn preprocess, regularization, threshold. Có thể chạy hai track: benchmark quy ước (official-size, cả test, công bố contamination và caveat) và sensitivity theo chính projection (purge khỏi train key X có mặt ở test bằng digest **không đọc nhãn test**, hoặc giữ train nguyên rồi báo metric trên subset unseen đã đăng ký trước). Cách purge bằng toàn bộ test X là protocol sensitivity có nhìn thấy covariate holdout, nên ghi riêng track. Khi có thêm holdout tương lai, không chạm feature test trong mọi bước lựa chọn. Nhóm X chỉ là thay thế cho capture, không chứng minh group độc lập. Trong Train*, tách validation theo digest key cố định, kiểm số lớp, áp dụng cùng seed và báo cả raw/multiplicity-weighted metrics. Các nhóm xung đột label trong train đánh dấu `ambiguous` và cách xử lý được quyết định chỉ trên train. Không majority-relabel test. Nếu thử multiclass phải tính xung đột category riêng và kiểm số group hiếm.

Local replay chỉ đánh giá kỹ thuật. Nếu thu nhãn mới, split theo `(site, sensor, capture/day, incident_id)` và thời gian, giữ cùng flow/cửa sổ cùng tập, khóa test khác ngày/site. Purge nhóm trùng và embargo bằng lookback thật nếu có. Với time window không chồng lấn được thì không rải ngẫu nhiên theo dòng.

## 12. Memory & Computational Feasibility

**VERIFIED audit RSS** 87,592 KiB (85.5 MiB) trong 241.5 s. Pass projection model 61,988 KiB (60.5 MiB) trong 86.2 s.

**ESTIMATED** dense float32 theo `N×D×4`, upper bound trước split/dedup. Full OHE dùng cardinality enum Train* chưa giảm rare bucket, giả định không thêm missing indicators. Solver có thể tạo copy và dùng float64, dự toán 2–4 lần matrix cộng runtime.

| Population | N | D | Dtype | Bytes | MiB matrix |
| --- | --- | --- | --- | --- | --- |
| pkt4, 4 proto + 3 numeric | 175,341 | 7 | float32 | 4,909,548 | 4.68 |
| flow6, 4 proto + 5 numeric | 175,341 | 9 | float32 | 6,312,276 | 6.02 |
| full, 39 numeric + vocab 3 enum | 175,341 | 194 | float32 | 136,064,616 | 129.76 |
| SGD batch tối đa | 10,000 | 9 | float32 | 360,000 | 0.34 |
| inference batch tối đa | 512 | 9 | float32 | 18,432 | 0.02 |

Linear binary D=7..194 có `(D+1)×8` byte cho hệ số float64 (~64–1,560 B). Scaler cần cỡ 16×D byte cho mean/scale. JSON/metadata/vocab/model bên ngoài có thể nâng artifact lên khoảng 5–100 KiB (ESTIMATED). Cây depth 4–6 có tối đa 31–127 node; nếu 64 B/node thì riêng node khoảng 2–8 KiB. Artifact thực tế cần đo sau fit và serialize, nhất là full vocab và thư viện.

Training dự kiến trên máy audit với một CPU worker, đặt `OMP_NUM_THREADS=1`, `OPENBLAS_NUM_THREADS=1`, `MKL_NUM_THREADS=1` khi có stack ML; không cài hoặc chạy trong audit. Logistic Regression L2 hoặc `SGDClassifier(loss="log_loss", random_state=6179)`, dùng mini-batch 2.000–10.000 cho SGD. Fit scaler train-only theo pass riêng rồi freeze nếu dùng incremental. Mỗi epoch logistic/SGD tuyến tính quét cỡ `N×D` phép tích lũy. Số epoch/hội tụ chưa đo, CPU throughput và latency cần benchmark ở ngày 3–4. Thử `DecisionTreeClassifier(max_depth=4–6, min_samples_leaf=...)` chỉ sau baseline. Không ưu tiên RF trong 5 ngày; RF không có `partial_fit` và memory phụ thuộc cây, node, dtypes và jobs. Dự toán matrix không bao gồm solver float64, Python, sparse overhead và lịch sử queue. Mục tiêu đo được trên máy audit ở lần chạy sau ≤512 MiB RSS training lean, ≤256 MiB cho adapter/inference process, một worker mỗi process và luôn theo dõi MemAvailable. Host inference deployment **UNKNOWN**.

## 13. Candidate ML Tasks & Models

| Ưu tiên | Đơn vị / target | Verdict và cách làm |
|---|---|---|
| 1. Benchmark UNSW offline | Flow public, `label` 0/1 | CONDITIONAL GO sau xác minh split. Majority + protocol-only, logistic L2, SGD log-loss và cây nhỏ. `typed42_X` giúp lượng hóa khoảng cách khi xuống `pkt4_X`. Off-domain diagnostic chưa phải bằng chứng triển khai |
| 2. Behavior EVE shadow | EVE flow đã emit. Khi có ground truth flow mới, target attack/benign | Hiện GO cho adapter/schema replay; NO-GO cho điểm risk người dùng nhận như detector. `pkt4_X` dùng cho phép so/ablation, `flow6_X` chỉ khi qua parity byte accounting. Một worker, logistic baseline khi có nhãn và nguồn EVE đã xác minh |
| 3. Alert triage Wazuh | Alert/incident đã phát, `actionable`/`not_actionable` do analyst | CONDITIONAL GO theo báo cáo trước, cần nhãn độc lập và log mới. Dùng severity baseline, logistic trên họ decoder + causal count nếu đủ ground truth. UNSW không cung cấp target này |
| 4. Multiclass UNSW | Flow public, Normal + chín lớp | Chỉ ablation offline sau khi binary ổn định. Group conflict và lớp hiếm khiến Macro-F1 dễ dao động. Không ánh xạ taxonomy sang bốn scenario local hay MITRE |
| 5. Anomaly detection local | Flow/window theo host, baseline benign | NO-GO hiện tại vì thiếu benign tin cậy và nhiều ngày. Sau khi bổ sung, thử robust percentile/MAD với train benign, future test có nhãn. Anomaly score không tự xác nhận attack |

Fallback trong 5 ngày là replay và schema coverage của EVE/Wazuh, giữ rule hiện hành làm baseline riêng. Các công việc đề xuất là detection khi flow/alert đã được ghi, không thiết kế target dự báo tương lai.

## 14. Recommended Evaluation & SIEM Inference Plan

1. **Offline public.** Train thử sau audit trên nhãn nhị phân. Pipeline v0 `proto`, `dur`, `spkts`, `dpkts`; tách biến thể `flow6_X` thêm `sbytes`,`dbytes` và upper bound `typed42_X` để đo trade-off. Parse finite, enforce nonnegative, `dur=0` hợp lệ, giữ zero packet chiều về khi hiện diện. Lowercase proto, allowlist TCP/UDP/ICMP và train mapping `OTHER`, tách token `<missing>` nếu dùng benchmark X42. Dùng `log1p` cho counters/duration, `StandardScaler` hoặc sparse-safe scaling fit train, dải clip từ train nếu dùng. Các giá trị vắng không được đổi thành zero. `service='-'` là danh mục gốc; nếu thử X42, schema xử lý nhóm `ct_*` riêng và không đưa vào adapter. Lưu version, allowlist, dtype, thứ tự X, SHA-256, split/group digest, fit provenance, lib/version, seed và threshold.
2. **Metrics và test.** Majority baseline và protocol-only. Binary PR-AUC, ROC-AUC phụ trợ, Macro-F1, precision, recall, confusion matrix, FPR với denominator Normal, metrics theo attack category với support. Report test cả seen/unseen X và macro theo group nếu nhóm là proxy. Train-only class weighting; validation tune threshold theo FPR/alert budget đã định hoặc precision floor. Kiểm thử protocol ablation và zero-duration sensitivity. Mọi điểm số suy ra từ public chỉ nói về public. Không tune theo local không nhãn hoặc dùng nhãn episode làm score quality.
3. **Parity gate giữa producer.** Đọc cặp PCAP/extractor được phép, chạy cùng dữ liệu qua exporter UNSW tương đương và Suricata cùng policy, khớp flow bằng capture id + 5-tuple + chronology. Với TCP/UDP/ICMP, kiểm chứng hướng initiator, flow splitting/timeout, packet retransmission hoặc drop, byte accounting header/encapsulation, ngưỡng lượng tử duration và counter semantics; báo unmatched, nonzero-delta, median/p95 delta. Nếu không có extractor/PCAP, giữ coverage-only. Nếu byte không qua gate, giới hạn v0 ở packet and duration. Dùng capture local mới có benign và attack đã adjudicate ở cấp flow để đo cả drift và classification. Có thể đặt gate nội bộ trước fit gồm >=99% schema availability ở subtype đã hỗ trợ, gain so với baseline ở cùng denominator và threshold theo review budget do owner chốt. Đây là mục tiêu đề xuất chưa đo.
4. **Inference route.** Consumer chỉ đọc EVE trực tiếp hoặc mirror lossless được phê duyệt, `event_type=flow` và timestamp producer hợp lệ. Score sau emit, không join với alert snapshot `flow.*`. Lưu `score_status=unsupported` khi sai schema/subtype, ghi lý do, schema version và aggregate coverage. Batch 128–512 hoặc flush 1 s, queue ≤4 batch, checkpoint path/inode+offset, tránh replay double-count, xử lý rotation và backlog, persist cursor, sidecar tách alert index. Giữ cả `event_time` và `ingested_at` để đo latency, replay luồng mới kiểm p50/p95, throughput, peak RSS, overflow và missing rate. Rule-only/AI-only/hybrid chỉ so trên cùng unit, telemetry và ground truth. Không đổi cấu hình SIEM trong audit.

## 15. Five-day Roadmap

| Ngày | Task | Deliverable | Gate / fallback |
|---|---|---|---|
| 1 | Xác minh vai trò split với manifest upstream, lock SHA và replay EVE/Wazuh | Split spec, coverage và contract v0 | Nếu provenance chưa đủ, dừng ở diagnostic + adapter |
| 2 | Dựng ETL offline, grouped validation, baseline rule/severity cho replay; thu manifest/nhãn local mới | Tập dẫn xuất riêng theo source, report overlap đã khóa | Nếu projected support quá thấp, ghi kết quả benchmark X42 và bỏ claim transfer |
| 3 | Khi được phép, train logistic hoặc SGD offline, ablation proto/counter; chốt threshold validation | Artifact benchmark cuối ngày 3 nếu qua gate; hash + preprocessing + feature spec | Chỉ xuất báo cáo nếu thiếu gate train. Artifact benchmark không đi production |
| 4 | Test khóa public, parity replay và đánh giá resource; đo independent test local khi có nhãn | Metrics seen/unseen, support từng lớp, coverage, RAM/CPU/latency | Local không nhãn thì chỉ báo đo kỹ thuật |
| 5 | Shadow deployment nếu có nguồn/nhãn/parity, diễn tập rotate/backlog | Replay sidecar và giao vận hành | Demo offline đọc luồng, severity baseline và danh sách blocker |

## 16. Open Questions & Blockers

| Mức | Điều còn thiếu | Bằng chứng để mở gate |
|---|---|---|
| P0 | Nguồn gốc chính xác tệp và vai trò đảo | Manifest/URL/checksum hoặc bản export có chứng cứ của người cung cấp. Chốt train/test theo nội dung, không đổi filename trong audit |
| P0 | Parity duration/packet direction và byte counting | PCAP được phép hoặc cặp record cùng capture/exporter, version Suricata/Argus/Bro/feature scripts, timeout và policy, số packet/byte theo hướng đã được đối chiếu |
| P0 | Local chưa có ground truth theo flow | Benign và attack độc lập, capture/ngày mới, event mapping/clock sync và adjudication; riêng triage cần nhãn actionable và not_actionable |
| P0 | Route live không xác minh | EVE trực tiếp/mirror lossless, export mới kèm `event_type`, `flow.*`, `proto`; index/mapping Wazuh chỉ dùng cho triage; quyền sidecar và budget máy thật |
| P1 | R102 áp đảo, R105 thiếu collect end | Reclip bằng manifest/snapshot đã kiểm trước nếu được duyệt, báo R102 tách riêng, bổ sung nhiều ngày/site/host |
| P1 | Leakage do 100-connection counters, mâu thuẫn key và rare class | Công thức order, tie, current inclusion, giá trị thiếu và origin; hash overlap theo projection và support ở từng tập |

## 17. Reproducibility & Evidence

Lệnh chạy từ thư mục gốc repo. JSON tổng hợp lưu tại `/tmp`. Các tệp công khai và log gốc chỉ đọc. SHA-256 của báo cáo trước, kiểm lại trước/sau, là `986320bc7b5f89078ec9b96d01dcfeb6282a32e722770c3c0d61c353adcac259`.

```bash
sha256sum DATASET_AUDIT_SIEM.md ../datasets/public/UNSW/*
free -b
df -B1 . /tmp
/usr/bin/time -v python3 -B audit_tools/unsw_audit.py ../datasets > /tmp/unsw_nb15_audit.json
/usr/bin/time -v python3 -B audit_tools/unsw_audit.py ../datasets --extra-projections > /tmp/unsw_nb15_extra.json
python3 -B audit_tools/unsw_report_tables.py /tmp/unsw_nb15_audit.json /tmp/unsw_nb15_extra.json > /tmp/unsw_nb15_sections.md
```

Main đọc 257.673 dòng public mỗi pass, 49 mục từ metadata, 20 `run.json`, 126.678 EVE raw và 934 alert Wazuh raw. Metadata 49 mục nhỏ nên đọc toàn bộ. `dataset_audit.py` cung cấp JSONL parser có cap line và các helper time/hash. Public dùng strict CSV UTF-8 BOM, profile/IQR bằng hai pass đọc từng dòng. Một digest map bounded cho mỗi projection. Pass extra chạy model projection và đếm Test* slice; không train model. Seed reservoir/group 6179. Numeric đã parse strict, profile typed dùng float64, model projection dùng float32. Quantile lấy order statistic reservoir, không nội suy. Tệp raw không xuất lại, snapshots không được đọc bởi script bổ sung. Các bước training/replay production ở mục 14–15 là đề xuất.

Trong phép đối chiếu metadata và producer, nguồn UNSW xác nhận kích thước split công bố, tài liệu Argus/OISF hỗ trợ ngữ nghĩa. Báo cáo giữ vai trò split ở mức **INFERRED** vì chưa có xác thực hash upstream. Các khoảng cách TV, overlap và coverage đều được tính từ hai file JSON tổng hợp, chưa có metric model.

## 18. Handoff Summary

```json
{
  "dataset_paths": [
    "../datasets/public/UNSW/UNSW_NB15_testing-set.csv",
    "../datasets/public/UNSW/UNSW_NB15_training-set.csv",
    "../datasets/public/UNSW/NUSW-NB15_features.csv",
    "../datasets/raw/<run>/{eve.json,alerts.json,run.json,ground_truth.csv}"
  ],
  "record_counts": {
    "Train*_inferred": 175341,
    "Test*_inferred": 82332,
    "local_raw_flow": 125628,
    "local_R102_flow": 123837,
    "local_raw_wazuh": 934,
    "local_episode": 20
  },
  "sample_unit": {
    "public": "exported bidirectional flow/connection",
    "local": "emitted EVE flow; Wazuh is alert"
  },
  "label_column": {
    "public": [
      "label",
      "attack_cat"
    ],
    "local_flow": "UNKNOWN"
  },
  "label_values": {
    "public_binary": {
      "0": 56000,
      "1": 119341
    },
    "attack_cat": [
      "Analysis",
      "Backdoor",
      "DoS",
      "Exploits",
      "Fuzzers",
      "Generic",
      "Normal",
      "Reconnaissance",
      "Shellcode",
      "Worms"
    ],
    "local_event_benign_verified": 0
  },
  "label_provenance": "UNSW cyber range public CSV; source GT and exporter config absent. Local GT episode only.",
  "independent_group_count": {
    "public_capture": "UNKNOWN",
    "local_run_manifests": 20,
    "local_run_days": 1
  },
  "split_keys": "Freeze checksum & validate swapped filename roles, group X (capture absent), lock Test*, seen/unseen slices; future local capture/site/day/incident.",
  "usable_features": {
    "v0_schema_replay": [
      "proto",
      "dur",
      "spkts",
      "dpkts"
    ],
    "v1_only_after_byte_parity": [
      "sbytes",
      "dbytes"
    ]
  },
  "incompatible_features": [
    "Wazuh alert counters as completed flow",
    "service/app_proto direct copy",
    "state mapping",
    "ct history",
    "TTL/packet timing/handshake",
    "targets and IDs"
  ],
  "inference_source": "direct emitted EVE flow or verified lossless mirror; Wazuh alert only for separate triage",
  "feature_coverage": {
    "raw_flow6": [
      125628,
      125628
    ],
    "Wazuh_flow6": [
      0,
      934
    ],
    "live": "UNKNOWN"
  },
  "available_ram": {
    "audit_initial_bytes": 3418517504,
    "inference_host": "UNKNOWN"
  },
  "recommended_task": "Offline UNSW binary benchmark; local coverage/parity replay until new flow ground truth",
  "recommended_model_candidates": [
    "Majority + protocol-only baseline",
    "L2 Logistic Regression",
    "SGDClassifier log_loss",
    "small tree ablation"
  ],
  "fallback": "Schema/replay sidecar and Wazuh severity/rule baseline, without a deployed UNSW score",
  "verdict": {
    "offline": "CONDITIONAL GO",
    "production_UNSW": "NO-GO",
    "instrumented_replay": "GO"
  },
  "blockers": [
    "upstream checksum/provenance of swapped roles",
    "feature/flow-boundary parity",
    "local labeled benign and attack",
    "live EVE/Wazuh export and independent replay"
  ],
  "overlap_test_rows": {
    "model_flow6_X": 36474,
    "model_pkt4_X": 39606,
    "typed42_X": 8541
  }
}
```

# Giao thức đóng băng `ait-dev-005`

> Bản máy đọc: `ml/protocols/ait_dev_005_protocol.json`. Runner chỉ chạy khi SHA-256 của file JSON
> khớp giá trị truyền vào dòng lệnh. Sửa giao thức sau khi đã chạy = tạo giao thức mới (`ait-dev-006`).

## 1. Mục đích và phạm vi

Đánh giá **phát triển** hệ thống AI học không giám sát: phân tích hành vi từ lịch sử cục bộ của từng
môi trường, chấm bất thường và hỗ trợ xếp hạng ưu tiên cảnh báo Wazuh. Dữ liệu: AIT-ADS, chỉ log Wazuh
manager. `santos` và `wilson` đã được phân tích ở các vòng trước nên kết quả là **development evaluation**.
Kiểm chứng cuối cùng (holdout) dùng các run lab mới, không thuộc giao thức này.

## 2. Dữ liệu

| Vai trò | Scenario |
|---|---|
| Fit (không nhãn) | fox, russellmitchell, shaw, wardbeck, wheeler |
| Calibration + chọn cấu hình | harrison |
| Test (mở một lần) | santos, wilson |

Mỗi scenario dùng một Behavioral Engine riêng (môi trường độc lập), dedup theo `dedup_key`.

## 3. Huấn luyện — không dùng nhãn

- Xử lý toàn bộ alert để xây lịch sử, sau đó lấy mẫu: reservoir phân tầng (scenario, host_status,
  direction, family, giờ), 20 mẫu/tầng, tổng ≤ 40.000, quota family theo căn bậc hai, family ≤ 35%, seed 1729.
- Isolation Forest: 200 cây, 256 mẫu/cây, `contamination="auto"`, seed 1729, một luồng.
- Ba bộ đặc trưng: `basic`, `basic+ext`, `basic+ext+conf`. Đầu vào model **không** có rule level, IP, ID,
  signature, thời gian tuyệt đối, ground truth.

## 4. Calibration

Thang `anomaly_score` 0–100 fit trên mẫu phân tầng của **harrison** (không nhãn, chống flood). Không bao giờ
fit lại trên test.

## 5. Bốn cấu hình

| | Điểm xếp hạng |
|---|---|
| A | Level Wazuh |
| B | Level + heuristic hành vi (không ML) |
| C | Isolation Forest, không dùng level |
| D | Level + Isolation Forest |

Cùng một cách gom campaign online (gap 30 phút) cho cả bốn. Alert level ≥ 12 vào làn critical, xem trước
và **tính vào workload**.

## 6. Quy tắc chọn trên harrison (viết trước, không đổi)

1. Trong các biến thể D dùng `noisy_or`, chọn bộ đặc trưng có **Workload@80% coverage nhỏ nhất**.
2. Chênh ≤ 2% so với tốt nhất → chọn Recall trung bình tại K = 10/20/50/100 cao hơn.
3. Vẫn hòa → chọn bộ đặc trưng đơn giản hơn.
4. C dùng cùng bộ đặc trưng với D; B dùng `noisy_or`.
5. `rank_fusion` vẫn được chấm và báo cáo nhưng **không được chọn** (không chạy được realtime).

`selection.json` được ghi và băm **trước khi đọc bất kỳ alert test nào**.

## 7. Chỉ số trên test (từng scenario và gộp)

| Nhóm | Chỉ số |
|---|---|
| Khả năng của SIEM | Coverage: phase có ≥ 1 alert Wazuh (giống nhau cho mọi cấu hình) |
| Ưu tiên của AI | Recall@K (10/20/50/100); Recall theo ngân sách 1%/5%/10% số campaign; Workload@Coverage 50/80/100% |
| Phát hiện | DR theo ngân sách review |
| Cảnh báo sai | FPR theo cửa sổ (host, 60 s) ngoài cửa sổ tấn công, tại cùng ngân sách |
| Tải công việc | Alert reduction tại từng ngân sách |
| Thời gian | Time-to-review mỗi phase (offline); latency xử lý mỗi alert p50/p95/p99 |

## 8. So sánh và cách kết luận

- **Chính:** D so với B — ML có thêm giá trị ngoài heuristic hành vi không.
- Phụ: D vs A, C vs A, B vs A.
- Khoảng tin cậy 95% bằng bootstrap trên các phase (2.000 lần, seed 1729). Chỉ được nói "cải thiện" khi
  khoảng của hiệu số không chứa 0; ngược lại ghi "không chứng minh được khác biệt".
- Phase không có alert Wazuh là giới hạn của đầu vào SIEM, không tính là AI bỏ sót.
- Ngoài cửa sổ tấn công là chưa gán nhãn, không phải benign đã xác minh → FPR là xấp xỉ.

## 9. Điều kiện dừng

Runner phải dừng (không ghi kết quả test) nếu: hash giao thức không khớp; thư mục output đã tồn tại;
`selection.json` chưa được ghi; RSS > 4 GiB; dữ liệu AIT không khớp checksum; runtime khác bản pinned.

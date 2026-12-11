# Kết quả thực nghiệm phần AI

> Phần này trình bày kết quả của mô-đun AI trong Đề tài 14: dùng học không giám sát để phân tích
> hành vi dựa trên lịch sử, phát hiện bất thường và hỗ trợ xếp hạng mức độ ưu tiên xử lý cảnh báo
> Wazuh. Toàn bộ số liệu lấy từ lần chạy `ait-dev-005` (thư mục `ml/artifacts/v2/ait-dev-005/`).

## 1. Câu hỏi đánh giá

Thực nghiệm trả lời ba câu hỏi:

1. **Gom nhóm cảnh báo** theo hành vi giúp giảm khối lượng công việc của người phân tích đến mức nào?
2. Khi người phân tích chỉ xem được một số lượng giới hạn, **các giai đoạn tấn công có nằm trong
   phần được xem** hay không?
3. **Học máy không giám sát** (Isolation Forest) có cải thiện thứ tự ưu tiên so với mức độ (level) do
   luật Wazuh gán và so với một heuristic hành vi không dùng học máy hay không?

## 2. Dữ liệu và thiết lập

### 2.1 Bộ dữ liệu

Do hệ thống SIEM của lab chưa hoàn thiện, giai đoạn phát triển sử dụng bộ dữ liệu công khai
**AIT Alert Data Set (AIT-ADS)** [1]. Bộ dữ liệu gồm cảnh báo Wazuh thật (`alerts.json`, kèm cảnh báo
Suricata đi qua Wazuh) thu từ tám mạng mô phỏng, mỗi mạng có nhiều ngày hoạt động bình thường và một
chuỗi tấn công gồm 10 giai đoạn có mốc thời gian (quét mạng, quét dịch vụ, dirb, wpscan, webshell,
bẻ mật khẩu, reverse shell, leo thang đặc quyền, dừng dịch vụ, rò rỉ dữ liệu qua DNS). Chỉ dùng cảnh
báo Wazuh, đúng với đầu vào thực tế của hệ thống.

| Vai trò | Kịch bản | Số cảnh báo |
|---|---|---:|
| Huấn luyện (không dùng nhãn) | fox, russellmitchell, shaw, wardbeck, wheeler | ≈ 1,13 triệu |
| Hiệu chỉnh và chọn cấu hình (validation) | harrison | 516.226 |
| Kiểm tra (test) | santos, wilson | 642.422 |

Nhãn tấn công **không được dùng khi huấn luyện**. Nhãn của harrison chỉ dùng để chọn cấu hình theo
quy tắc viết sẵn; nhãn của tập test chỉ được đọc sau khi điểm đã được khóa bằng mã băm.

### 2.2 Hệ thống được đánh giá

Mỗi cảnh báo đi qua **Behavioral Feature Engine**: với từng máy nội bộ, từng IP nguồn và từng cặp
nguồn–máy, engine học hành vi bình thường từ quá khứ (tần suất đa độ phân giải, mức độ mới lạ của
loại luật, độ lan rộng tới nhiều máy/cổng, giờ hoạt động) và chỉ dùng dữ liệu hiện tại và quá khứ.
Đặc trưng không chứa IP, ID hay level của luật. Isolation Forest được huấn luyện trên mẫu phân tầng
của tập train để cho ra **điểm bất thường 0–100**. Các cảnh báo được **gom thành campaign** trực tuyến
theo (nguồn, máy, họ luật) với khoảng nghỉ 30 phút.

Bốn cấu hình được so sánh trên cùng một tập campaign:

| Cấu hình | Tiêu chí xếp hạng |
|---|---|
| **A** | Level của luật Wazuh |
| **B** | Level kết hợp heuristic hành vi cố định (không học máy) |
| **C** | Điểm bất thường của Isolation Forest (không dùng level) |
| **D** | Level kết hợp điểm bất thường (noisy-OR) |

Cảnh báo có level ≥ 12 luôn được xem trước và được tính vào khối lượng công việc.

### 2.3 Quy trình chống thiên lệch

Toàn bộ thiết lập, tham số, quy tắc chọn cấu hình và cách tính chỉ số được **đóng băng trong một giao
thức trước khi chạy** (`ml/protocols/ait_dev_005_protocol.json`, SHA-256 `bb6b8eed…f5fc0a`). Lần chạy
chia hai pha: pha 1 huấn luyện và chọn cấu hình trên harrison; pha 2 mở tập test **đúng một lần** với
cấu hình đã khóa. Hai kịch bản test đã được dùng để phân tích ở các vòng phát triển trước, vì vậy kết
quả dưới đây là **đánh giá phát triển**, không phải kiểm chứng độc lập.

### 2.4 Chỉ số

| Chỉ số | Ý nghĩa |
|---|---|
| Độ phủ SIEM | Tỷ lệ giai đoạn tấn công có ít nhất một cảnh báo Wazuh — giới hạn trên chung cho mọi cấu hình |
| Recall@K | Tỷ lệ giai đoạn tấn công (có cảnh báo) xuất hiện trong K campaign đầu danh sách |
| Workload@Coverage | Số campaign phải xem để chạm 50%, 80%, 100% số giai đoạn có cảnh báo |
| Giảm cảnh báo | 1 − số campaign được xem / số cảnh báo gốc |
| So sánh | Hiệu số Recall giữa hai cấu hình, khoảng tin cậy 95% bằng bootstrap ghép cặp (2.000 lần) |

Một kết luận "tốt hơn" hoặc "thấp hơn" chỉ được đưa ra khi khoảng tin cậy của hiệu số không chứa 0.

## 3. Kết quả trên tập validation (harrison)

516.226 cảnh báo được gom thành **2.898 campaign**; SIEM có cảnh báo cho cả 10/10 giai đoạn.

| Cấu hình | Workload 50% / 80% / 100% | Recall@10 / 20 / 50 / 100 |
|---|---|---|
| A | 32 / 42 / 51 | 0,40 / 0,40 / 0,90 / 1,00 |
| B | 9 / 9 / 86 | 0,80 / 0,90 / 0,90 / 1,00 |
| C (basic) | 14 / 23 / 46 | 0,40 / 0,50 / 1,00 / 1,00 |
| D (basic) — được chọn | 14 / 23 / 52 | 0,40 / 0,50 / 0,90 / 1,00 |
| D (basic + mở rộng) | 42 / 61 / 118 | 0,40 / 0,40 / 0,50 / 0,90 |
| D (basic + mở rộng + độ tin cậy lịch sử) | 60 / 60 / 248 | 0,40 / 0,40 / 0,40 / 0,90 |

Theo quy tắc đã đóng băng (Workload@80% nhỏ nhất trong các biến thể D triển khai được), cấu hình
**D với bộ đặc trưng basic** được chọn. Trên validation, D cần 23 campaign để chạm 80% giai đoạn tấn
công, ít hơn A (42). Thêm đặc trưng mở rộng và đặc trưng độ tin cậy lịch sử làm kết quả kém đi.

## 4. Kết quả trên tập test

### 4.1 Tổng hợp hai kịch bản (642.422 cảnh báo, 20 giai đoạn)

642.422 cảnh báo được gom thành **7.611 campaign**. SIEM có cảnh báo cho **18/20 giai đoạn (90%)**;
giai đoạn *dừng dịch vụ* không sinh cảnh báo Wazuh nào ở cả hai kịch bản.

| Cấu hình | Workload 50% / 80% / 100% | Recall@10 / 20 / 50 / 100 |
|---|---|---|
| A | 41 / **52** / 2.377 | 0,33 / 0,33 / 0,67 / **0,89** |
| B | **33** / 82 / **1.207** | 0,33 / **0,44** / **0,72** / 0,83 |
| C | 136 / 2.611 / 7.271 | 0,33 / 0,33 / 0,33 / 0,39 |
| D (được chọn) | 137 / 2.611 / 7.271 | 0,33 / 0,33 / 0,33 / 0,39 |

### 4.2 Từng kịch bản

| Kịch bản | Cấu hình | Campaign | Workload 50% / 80% / 100% | Recall@10 / 20 / 50 / 100 |
|---|---|---:|---|---|
| santos (82.307 cảnh báo) | A | 2.883 | 25 / 25 / 1.643 | 0,33 / 0,44 / 0,89 / 0,89 |
| | B | 2.883 | 28 / 176 / 597 | 0,44 / 0,44 / 0,67 / 0,67 |
| | D | 2.883 | 53 / 982 / 2.717 | 0,33 / 0,33 / 0,44 / 0,67 |
| wilson (560.115 cảnh báo) | A | 4.728 | 25 / 25 / 273 | 0,33 / 0,33 / 0,89 / 0,89 |
| | B | 4.728 | 25 / 26 / 26 | 0,33 / 0,44 / 1,00 / 1,00 |
| | D | 4.728 | 238 / 2.081 / 2.581 | 0,33 / 0,33 / 0,33 / 0,33 |

### 4.3 So sánh có khoảng tin cậy (tổng hợp)

Hiệu số Recall (điểm phần trăm), khoảng tin cậy 95%:

| So sánh | K = 10 | K = 20 | K = 50 | K = 100 |
|---|---|---|---|---|
| D − B | 0 [0; 0] | −10 [−25; 0] | **−35 [−55; −15]** | **−40 [−60; −20]** |
| D − A | 0 [0; 0] | 0 [0; 0] | **−30 [−50; −10]** | **−45 [−65; −25]** |
| B − A | 0 [0; 0] | +10 [0; +25] | +5 [−10; +25] | −5 [−20; +10] |

Ô in đậm: khoảng tin cậy không chứa 0, kết luận "thấp hơn". Các ô còn lại: không chứng minh được
khác biệt.

### 4.4 Hiệu năng

| Chỉ số | Giá trị |
|---|---|
| Thời gian xử lý mỗi cảnh báo (engine + đặc trưng + chấm điểm) | p50 0,43 ms; p95 0,65 ms; p99 1,02 ms |
| Bộ nhớ đỉnh khi chấm tập test | 212 MiB |
| Giảm cảnh báo khi xem 100 campaign đầu | 99,98% |

Ngoài ra, service thời gian thực (đọc `alerts.json`, checkpoint, outbox, ghi Bulk) đã được kiểm thử
replay trên 63.574 cảnh báo: kết quả trùng khớp hoàn toàn với chạy offline, không mất và không trùng
cảnh báo khi bị kill tiến trình, xoay vòng log hay lỗi Bulk một phần.

## 5. Thảo luận

**Gom campaign là đóng góp lớn nhất.** Gom cảnh báo theo hành vi giảm khối lượng từ 642.422 cảnh báo
xuống 7.611 mục cần xem. Chỉ cần xem 100 campaign đầu theo level Wazuh (cấu hình A), người phân tích
đã chạm 89% số giai đoạn tấn công mà SIEM phát hiện được. Đây là lợi ích rõ ràng và ổn định trên cả
validation và test.

**Học máy không giám sát không cải thiện thứ tự ưu tiên.** Trên tập test, cấu hình D không tốt hơn A
hay B ở K = 10 và K = 20, và thấp hơn có ý nghĩa ở K = 50 và K = 100. Ở wilson, D chỉ đưa được 3/9
giai đoạn vào top 100, trong khi A đưa được 8/9. Hai nguyên nhân chính:

- *Bất thường không đồng nghĩa với tấn công.* Mạng có nhiều hành vi hiếm nhưng hợp lệ; Isolation
  Forest xếp chúng lên đầu và đẩy các campaign tấn công — vốn có level luật cao — xuống thấp. Vì C và
  D cho kết quả gần như trùng nhau, phép kết hợp noisy-OR để điểm bất thường lấn át level.
- *Lựa chọn trên validation không ổn định.* Lợi thế của D trên harrison (23 so với 42 campaign tại
  80%) không lặp lại trên test (2.611 so với 52). Với chỉ 10 giai đoạn tấn công để chọn, khác biệt trên
  validation có thể là ngẫu nhiên. Giao thức đóng băng giúp phát hiện điều này thay vì báo cáo con số
  validation như kết quả.

**Heuristic hành vi (B) cạnh tranh được với level luật (A)** nhưng chưa vượt trội có ý nghĩa thống
kê: B tốt hơn ở wilson (phủ 100% sau 26 campaign so với 273), kém hơn ở santos.

**Thêm đặc trưng không giúp ích.** Trên validation, bộ đặc trưng basic tốt hơn bộ mở rộng, và đặc
trưng độ tin cậy lịch sử làm kết quả kém đi — phù hợp với lo ngại rằng mô hình dễ coi đối tượng mới
là bất thường.

## 6. Giới hạn

1. Tập test chỉ có 20 giai đoạn tấn công, nên mỗi giai đoạn tương ứng 5–11 điểm phần trăm Recall và
   khoảng tin cậy rộng.
2. Hai kịch bản test đã được phân tích trong các vòng phát triển trước; kết quả là đánh giá phát triển.
   Kiểm chứng độc lập cần các run mới trên lab của nhóm.
3. Nhãn AIT-ADS là cửa sổ thời gian của từng giai đoạn, không phải nhãn từng cảnh báo. Cảnh báo ngoài
   cửa sổ chưa được xác minh là lành tính, nên tỷ lệ cảnh báo sai (FPR) theo cửa sổ chỉ là xấp xỉ và
   không được dùng làm kết luận chính.
4. Độ trễ đo khi xử lý offline (replay), chưa phải độ trễ đầu–cuối trên hệ thống Wazuh đang chạy.
5. Giai đoạn không sinh cảnh báo Wazuh (dừng dịch vụ) là giới hạn của đầu vào SIEM; không cấu hình xếp
   hạng nào có thể phát hiện.

## 7. Kết luận

- Hệ thống AI xây dựng được đầy đủ chuỗi xử lý: học hành vi từ lịch sử cục bộ của từng môi trường,
  chấm bất thường, gom campaign và xếp hạng ưu tiên, chạy được thời gian thực (p95 dưới 1 ms mỗi cảnh
  báo) và có quy trình đánh giá tái lập.
- **Gom campaign theo hành vi giảm 99,98% khối lượng xem xét** trong khi vẫn giữ 89% giai đoạn tấn
  công trong 100 mục đầu.
- **Trên AIT-ADS, điểm bất thường từ Isolation Forest không cải thiện thứ tự ưu tiên** so với level
  của luật Wazuh và heuristic hành vi; ở ngân sách xem 50–100 campaign, kết quả thấp hơn có ý nghĩa
  thống kê. Phát hiện bất thường không giám sát vì vậy phù hợp làm **tín hiệu bổ sung có giải thích**
  (lý do bất thường hiển thị cho người phân tích) hơn là tiêu chí xếp hạng chính.
- Hướng tiếp theo: triển khai service với cấu hình A hoặc B kèm gom campaign lên Wazuh Dashboard;
  thiết kế phép kết hợp không để điểm bất thường lấn át level luật; và đánh giá lại theo một giao thức
  mới trên các run lab của nhóm.

## Tài liệu tham khảo

[1] M. Landauer, F. Skopik, M. Wurzenberger, "AIT Alert Data Set", Zenodo, 2023,
doi:10.5281/zenodo.8263181. Giấy phép CC BY 4.0.

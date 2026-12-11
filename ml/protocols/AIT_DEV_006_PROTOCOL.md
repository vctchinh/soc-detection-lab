# Giao thức đóng băng ait-dev-006

Thí nghiệm phát triển dùng AIT-ADS, chỉ log Wazuh. Train gồm fox, russellmitchell, shaw, wardbeck, wheeler. Harrison dùng để calibration và chọn. Santos và wilson đã mở trong ait-dev-005, nên mọi kết luận test mang nhãn **reused-test, optimistic (lạc quan)**. Run lab mới là holdout.

## Phiên và đặc trưng

Mỗi scenario có engine riêng, dedup canonical key, clock đơn điệu theo thứ tự đến. Tác nhân là nguồn gốc của cảnh báo, fallback host đã resolve. Nếu thiếu cả hai thì vector và điểm phiên bằng 0. Gap 1.800 giây, TTL 3.600 giây, tối đa 65.536 tác nhân hoạt động. Tập phân biệt và lịch sử bậc có cap 256. Khi gặp quá nhiều family, entropy gộp các family vượt cap vào một nhóm. Không tách phiên theo family.

Bậc thô recon 0, web 1, credential 2, execution 3 và privilege 4. Audit/system/other chỉ lên bậc execution với group thực thi đã khai báo. Bỏ qua bậc không ánh xạ khi đếm chuyển bậc. Danh sách chính xác nằm trong JSON. Đây là luật miền mô tả, không suy từ nhãn hay khẳng định một kỹ thuật ATT&CK.

Vector dùng tiền tố đến và gồm alert hiện tại. Log1p cho các số đếm, entropy tính theo bit, rate dùng tối thiểu một phút exposure. Severity chỉ dùng trong xếp hạng/fusion, không có trong vector. IP và các định danh chỉ dùng làm khóa trạng thái. Campaign review giữ nguyên từ ait-dev-005, khóa theo peer/host/family và gap 30 phút; session anomaly của campaign là max thành viên.

## Fit, scale và chọn

Một reservoir giữ tối đa một tiền tố chọn đều cho mỗi phiên. Khi phiên đóng, đưa mẫu vào reservoir theo scenario, floor(log2 số alert), số family và bậc max của chính tiền tố. Mỗi tầng 20, tổng tối đa 40.000, quota căn bậc hai theo số ứng viên còn trong từng bucket số family, cap 35%, seed 1729. Hết TTL hoặc bị loại do chạm cap cũng đóng phiên. Nếu quota không khả thi và không còn mẫu, dừng. Fit IF 200 cây, tối đa 256 mẫu/cây, contamination auto, seed 1729, một luồng. Calibration lấy mẫu tương tự trên Harrison. Cả hai bước label-free.

| Cấu hình | Xếp hạng campaign |
| --- | --- |
| A | Mức độ Wazuh như ait-dev-005 |
| B | Noisy-OR từng alert với heuristic, max campaign, như ait-dev-005 |
| D | Noisy-OR từng alert với IF basic và scale đóng băng của ait-dev-005, max campaign |
| E | Max session anomaly |
| F | Noisy-OR của max severity và max session anomaly |
| G | Severity trước, rồi max session anomaly |
| H | Severity trước, rồi max của session anomaly và behavior score |

Tất cả xem làn level ≥12 trước và tính làn vào workload. A/B/D dùng khóa phá hòa cũ. G/H tiếp theo dùng first_seen và campaign_id. E/F phá hòa bằng first_seen và campaign_id.

Trên Harrison chọn F/G/H có Workload@80% thấp nhất. Trong 2% tương đối so với tốt nhất, ưu tiên Recall trung bình K=10/20/50/100 cao nhất. Nếu còn hòa, ưu tiên G, H, F. AUC chỉ mô tả ở Harrison, dùng vector phiên lúc đóng và một nhãn chỉ báo có ít nhất một alert trong cửa sổ tấn công. AUC không đi vào luật chọn.

## Hai pha và kết luận

Select xác minh, fit, calibrate, chấm validation, ghi selection.json exclusive và hash. Release-test yêu cầu hash chọn, code và model/scale giữ nguyên. Ghi marker exclusive trước khi mở tệp test, khóa hash SQLite trước khi diễn giải nhãn test. Chấm tất cả cấu hình trên cùng tập campaign; ghi rõ cấu hình đã chọn. D luôn dùng model/scale basic đã xác minh từ selection.json của ait-dev-005.

Dùng chỉ số ait-dev-005 theo từng scenario và gộp. So sánh cấu hình chọn với A và B; so sánh phụ E với D. Bootstrap ghép cặp 2.000 lần, seed 1729, khoảng 95% trên phase GT. Chỉ ghi “cải thiện” nếu cả hai khoảng so với A và B đều có cận dưới dương tại cả K=50 và K=100 trong cùng phạm vi. Kết luận phải mang nhãn reused-test. FPR ngoài cửa sổ là xấp xỉ. Phase không có alert là giới hạn coverage SIEM.

Runtime Linux Python 3.12.3 và dependency pin của ait-dev-005, một luồng, guard RSS 4 GiB. SQLite dùng scratch Linux, xuất nguyên tử. Version code và file giao thức được đóng băng giữa hai pha.

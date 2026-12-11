# Bàn giao runner ait-dev-006

Giao thức được đóng băng trước khi chạy thí nghiệm. SHA-256 của `ml/protocols/ait_dev_006_protocol.json` là **514271842c07f7aa64d1357ed09e369bf2f79eaaf45aa3937ffd5909d5cfd513**. Runner hard-code hash này và đối chiếu lại hằng số khi mở mỗi pha.

## Tệp và điểm vào

| Mục giao thức | Tệp mới | Lớp / hàm và cơ chế |
| --- | --- | --- |
| Phiên nhân quả | `behavior/session.py` | `ActorSessionizer.update` nhóm theo nguồn gốc hoặc host, TTL/LRU, gap 30 phút, snapshot/restore. `SessionState.add` cập nhật các thống kê tăng dần. `stage_for` ánh xạ quy tắc miền đã đóng băng. |
| Vector | `behavior/session_features.py` | `SESSION_FEATURES` và `session_vector` tạo 17 số từ tiền tố đã gồm alert hiện tại. Stage ups lưu số đếm 3 cho ba lần tăng và biểu diễn bằng log1p(3) trong vector. Severity ở trạng thái xếp hạng, bên ngoài vector. |
| Mẫu và quota | `behavior/session_sampling.py` | `SessionPrefixes` giữ một mẫu uniform trong mỗi phiên mở. `SessionSampler` áp cap theo tầng và quota 35% trên bucket số family, dùng lại bộ chia quota căn bậc hai của V2. |
| Fit, calibration và chấm | `ait_session_dev.py` | `sample`, `fit`, `score_scenario` dùng engine và score path hiện có cho A/B/D. IF phiên chấm theo lô các vector tiền tố đã tạo nhân quả. Bất thường phiên của campaign lấy max thành viên. Cấu hình F gộp hai cực đại ở cấp campaign. |
| Parity và thứ hạng | `ait_session_dev.py` | `baseline_metadata` xác minh hash selection/model/scale basic của 005. `rank` dùng lại ranking A/B/D và bổ sung E/F/G/H trên cùng tập campaign. |
| Cổng chạy và chọn | `ait_session_dev.py` | `preflight`, `protocol_constants`, `choose`, `select`, `release_test` kiểm tra giao thức/runtime/checksum/split, khóa code manifest, tạo selection exclusive, tiêu thụ release một lần trước khi mở test. |
| Chỉ số và AUC | `ait_session_dev.py` | Dùng lại `ait_behavior_dev.label_metrics` và `ait_behavior_metrics.bootstrap`. `validation_auc` chỉ mô tả vector cuối phiên của Harrison. `test_comparisons` kiểm cận dưới dương so với cả A/B tại K=50/100. |
| Giao thức | `ml/protocols/ait_dev_006_protocol.json`, `ml/protocols/AIT_DEV_006_PROTOCOL.md` | Cố định split, feature và tham số, luật chọn, reused-test và điều kiện kết luận. |
| Test | `ml/tests_v2/test_session_g6.py` | Kiểm tra nhân quả, giới hạn bộ nhớ, đổi IP, hợp đồng, chuỗi bậc, sampler, lựa chọn, cổng chạy, parity và artifact của hai pha. |

Các module Python nằm dưới `ml/src/siem_ml_v2/`. Các module đã dùng cho 005, hai protocol 005, V1 và các artifact cũ giữ nguyên.

## Kiểm thử

Chạy `PYTHONPATH=ml/src:ml/tests_v2 ~/.cache/ait-v2-runtime-20261209-001/bin/python -B -m unittest discover -s ml/tests_v2`. **91/91 test pass**, gồm 80 test cũ và 11 test mới. Test parity so sánh hàng điểm và thứ hạng A/B/D trực tiếp với SQLite do runner 005 tạo từ cùng fixture. Dòng lỗi SHA trong log là trường hợp từ chối có chủ ý.

```text
.........
----------------------------------------------------------------------
Ran 91 tests in 28.083s

OK
```

## Ước lượng tài nguyên

Mốc tham chiếu 005 theo yêu cầu là **~22 phút select** và **~8 phút release**. Dự trù **~25–33 phút select** và **~9–12 phút release** cho 006, tương đương khoảng 1,1–1,5× khi điều kiện I/O tương đương. Runner chấm model D một lần và IF phiên một lần trên alert có tác nhân. Pha select replay Harrison riêng để lấy mẫu calibration rồi mới chấm, và xuất vector cuối phiên phục vụ AUC. Phần chi phí score IF phiên trong latency là thời gian batch chia cho số alert của batch. Độ trễ hàng đợi và I/O SQLite nằm ngoài số đo này.

Dự trù **~1–2,5 GiB RSS** tùy số tác nhân hoạt động, số tầng, kích thước bảng thứ hạng và số host window. Guard cứng đặt ở 4 GiB. SQLite chạy trên scratch Linux, gồm tệp điểm lớn hơn do kéo theo bảng session. Chừa vài GiB ở cả scratch và ổ đích. Đây là ước lượng, chưa có benchmark 006 trên AIT thật.

## Lệnh chạy trong Ubuntu WSL

Runner đọc baseline `ml/artifacts/v2/ait-dev-005/models/basic/` và SHA-256 trong selection của 005. Chạy từ root repo. Tệp log nằm cạnh output để không tạo trước thư mục run.

```bash
cd /mnt/d/Hoc_Tap/2026-2027/KI_1/An_ninh_may_tinh/soc/soc-detection-lab
nohup setsid env PYTHONPATH=ml/src "$HOME/.cache/ait-v2-runtime-20261209-001/bin/python" -B \
  -m siem_ml_v2.ait_session_dev select \
  --protocol ml/protocols/ait_dev_006_protocol.json \
  --protocol-sha256 514271842c07f7aa64d1357ed09e369bf2f79eaaf45aa3937ffd5909d5cfd513 \
  --data-root ../datasets/public/AIT-ADS --out ml/artifacts/v2/ait-dev-006 \
  > ml/artifacts/v2/ait-dev-006-select.log 2>&1 < /dev/null &
tail -f ml/artifacts/v2/ait-dev-006-select.log
```

Xem tiến trình bằng `pgrep -af 'siem_ml_v2.ait_session_dev (select|release-test)'`. Pha 1 hoàn tất khi log in `selection SHA-256` và `execution.json` là `awaiting_test_release`. Đọc `validation_report.md`, `selection.json` và xác nhận trước khi mở test.

```bash
selection_hash="$(cat ml/artifacts/v2/ait-dev-006/selection.sha256)"
nohup setsid env PYTHONPATH=ml/src "$HOME/.cache/ait-v2-runtime-20261209-001/bin/python" -B \
  -m siem_ml_v2.ait_session_dev release-test \
  --protocol ml/protocols/ait_dev_006_protocol.json \
  --protocol-sha256 514271842c07f7aa64d1357ed09e369bf2f79eaaf45aa3937ffd5909d5cfd513 \
  --data-root ../datasets/public/AIT-ADS --out ml/artifacts/v2/ait-dev-006 \
  --selection-sha256 "$selection_hash" \
  > ml/artifacts/v2/ait-dev-006-release-test.log 2>&1 < /dev/null &
tail -f ml/artifacts/v2/ait-dev-006-release-test.log
```

Pha 2 hoàn tất khi log in `completed; test scores SHA-256` và `execution.json` là `completed`. Đọc `report.md`, `metrics.json`, `model_card.md`. `test_release.json` chỉ báo quyền mở test đã tiêu thụ. Nếu lỗi sau khi tạo marker, giữ nguyên artifact/log để chẩn đoán.

## Giới hạn

- **Reused-test, optimistic (lạc quan)**. Santos/Wilson đã mở trong 005. Kết quả 006 chỉ dùng phát triển; run lab mới là holdout. Kết luận cải thiện đòi hỏi khoảng hiệu số dương so với cả A/B tại K=50 và K=100.
- STAGE_MAP là quy tắc miền thô. Group thực thi có thể thiếu và IP nguồn có thể được dùng chung. Điều đó ảnh hưởng cả cách gom phiên và khả năng diễn giải chuyển bậc.
- Quota phụ thuộc số phiên còn lại ở mỗi bucket số family. Nếu một quần thể không có mẫu khả thi ở cap 35%, runner dừng. Không hạ chuẩn quota sau khi nhìn kết quả. State bị loại ở TTL hoặc cap được coi là phiên đóng.
- AUC Harrison dùng vector lúc phiên đóng để mô tả. Điểm dùng xếp hạng vẫn được tính từ tiền tố của từng alert.
- Runner dừng khi sai hash/checksum/runtime, baseline thay đổi, selection không xác định được hoặc RSS chạm 4 GiB. Phiên này dừng sau code, giao thức và test tổng hợp.

# Bàn giao runner ait-dev-005

Runner có hai pha độc lập. Pha chọn kết thúc bằng hash lựa chọn trên Harrison. Pha test chỉ mở sau khi nhận đúng hash và ghi dấu mở test bằng thao tác exclusive. Phiên này chỉ chạy fixture tổng hợp.

## Đối chiếu giao thức với code

| Mục | Tệp và điểm vào | Kiểm soát |
| --- | --- | --- |
| Preflight | ait_behavior_dev.py · preflight, protocol_constants, runtime_check | Kiểm tra SHA-256 byte với cả giá trị CLI và hash đóng băng, Linux/runtime pin, split, CIDR, sampler, model, feature set, campaign gap, fusion và ngân sách. |
| Truy vết | ait_behavior_dev.py · code_manifest | Ghi SHA-256 các tệp Python V2, Python V1 dùng chung và hai registry, cùng HEAD và trạng thái Git. Tệp code/registry phải giữ nguyên khi mở test. |
| Cách ly đầu vào | load_ait.py · verify_inputs, ait_behavior_dev.py · scoped_manifest, canonical | Xác minh riêng từng member thuộc pha, loader chỉ mở Wazuh, chặn scenario ngoài phạm vi, dedup theo canonical key trong từng scenario. API verify mặc định của pipeline cũ giữ nguyên. |
| Fit và calibration | ait_behavior_dev.py · sample, save_models, behavior/model.py · ISOLATION_FOREST | Mỗi scenario một engine. Lấy mẫu phân tầng có quota family sau khi engine nhận alert. Fit ba model trên train, lấy mẫu Harrison để fit scale validation. Lưu và băm từng model/scale. |
| Chấm và gom campaign | ait_behavior_dev.py · score_scenario, rank_campaigns | Dùng hàm chung trong service/pipeline.py. SQLite lưu alert, raw/anomaly/priority và campaign. RRF tính trên campaign của từng scenario và quần thể gộp. |
| Chọn cấu hình | ait_behavior_dev.py · selection_rule, select | Chỉ xét D/noisy-OR. Tối thiểu Workload@80%, xét nhóm trong 2% tương đối theo Recall@K trung bình, sau đó ưu tiên bộ đơn giản. C theo D, B dùng noisy-OR. |
| Cổng test | ait_behavior_dev.py · release_test | Kiểm tra selection, code, model và scale trước khi ghi test_release.json. Mở file test sau marker. Khóa SHA-256 của SQLite trước đọc nhãn. Không fit lại khi release. |
| Chỉ số và kết luận | ait_behavior_metrics.py · read_phases, Evaluation, bootstrap, comparisons | Tính per-scenario và pooled, có mẫu số. Bootstrap ghép cặp 2.000 lần, seed 1729. Khoảng chứa 0 ghi “không chứng minh được khác biệt”. |
| Kiểm thử | ml/tests_v2/test_ait_behavior_dev.py | Chín test gồm hai pha trên AIT JSONL/CSV giả, kiểm tra cổng, thứ tự mở file, chỉ số, bootstrap và parity từng alert với score_one. |

Ngân sách phần trăm làm tròn lên và luôn tính toàn bộ làn critical vào review. Recall và DR lấy mẫu số là phase có cảnh báo Wazuh. Bootstrap trên toàn bộ phase GT gồm các phase không có cảnh báo, với đóng góp 0 ở cả hai cấu hình. Time-to-review dùng thời điểm alert sớm nhất trong tập review trừ thời điểm bắt đầu phase. Latency đo engine + feature + chấm ba model, tách SQLite và xếp campaign.

FPR chỉ đếm ô host × 60 giây có cảnh báo và nằm hoàn toàn ngoài cửa sổ gắn nhãn, mỗi ô đếm một lần. Alert thiếu host không được gộp thành một host giả. Phần gộp giữ host window và danh tính campaign tách theo scenario. Phép checksum đọc byte của CSV nhãn dùng chung. Parser diễn giải riêng các dòng của scenario đã được phép trong pha.

## Kiểm thử

Chạy `PYTHONPATH=ml/src:ml/tests_v2 ~/.cache/ait-v2-runtime-20261209-001/bin/python -B -m unittest discover -s ml/tests_v2` trong Ubuntu WSL. **80/80 test pass**, gồm 71 test cũ và 9 test runner. Sau đây là phần kết thúc của output.

```text
.................................................................
----------------------------------------------------------------------
Ran 80 tests in 52.105s

OK
```

## Ước lượng tài nguyên

Ngoại suy từ G3b 003/004, chưa đo trên ait-dev-005. Replay G3b khoảng 1.150–1.460 alert/s; chấm ba model và xếp campaign khoảng 690–890 alert/s. Harrison cần replay hai lượt để fit scale và chấm sau calibration.

| Công việc | Khối lượng | Ước lượng |
| --- | ---: | --- |
| Replay năm scenario train | 1,13 triệu | 13–17 phút, cộng thời gian xác minh và fit |
| Calibration và chấm Harrison | 516 nghìn | 16–21 phút, cộng thống kê và xuất SQLite |
| Toàn pha select | Train + Harrison | 30–50 phút |
| Toàn pha release-test | 642 nghìn | 20–35 phút, gồm chấm, xếp hạng, chỉ số và xuất |

RSS G3b khoảng 490–491 MiB. Quota cuối là 40.000 vector; bộ nhớ reservoir trước quota tăng theo số tầng. Ledger đánh giá cũng tăng theo số host window, campaign và dung lượng bảng thứ hạng. Dự trù **0,7–2,5 GiB RSS**, với guard **4 GiB**. Cần vài GiB trống ở cả scratch Linux và ổ output cho SQLite và tệp xuất tạm. Tốc độ /mnt/d có thể chi phối thời gian xác minh, replay và xuất.

## Chạy trong Ubuntu WSL

Chạy pha 1 từ root repo. Log đặt cạnh thư mục kết quả để không tạo thư mục output trước preflight.

```bash
cd /mnt/d/Hoc_Tap/2026-2027/KI_1/An_ninh_may_tinh/soc/soc-detection-lab
nohup setsid env PYTHONPATH=ml/src "$HOME/.cache/ait-v2-runtime-20261209-001/bin/python" -B \
  -m siem_ml_v2.ait_behavior_dev select \
  --protocol ml/protocols/ait_dev_005_protocol.json \
  --protocol-sha256 bb6b8eed518b713bce5c2ea51b2dddc8f5193729c9025dc3f421c28a20f5fc0a \
  --data-root ../datasets/public/AIT-ADS --out ml/artifacts/v2/ait-dev-005 \
  > ml/artifacts/v2/ait-dev-005-select.log 2>&1 < /dev/null &
tail -f ml/artifacts/v2/ait-dev-005-select.log
```

Kiểm tra tiến trình bằng `pgrep -af 'siem_ml_v2.ait_behavior_dev (select|release-test)'`. Pha 1 xong khi log in `selection SHA-256` và `execution.json` là `awaiting_test_release`. Đọc `validation_report.md`, bảng lựa chọn trong `selection.json` và đối chiếu hash trước khi mở test.

Khi đã duyệt, chạy pha 2 từ cùng root repo.

```bash
selection_hash="$(cat ml/artifacts/v2/ait-dev-005/selection.sha256)"
nohup setsid env PYTHONPATH=ml/src "$HOME/.cache/ait-v2-runtime-20261209-001/bin/python" -B \
  -m siem_ml_v2.ait_behavior_dev release-test \
  --protocol ml/protocols/ait_dev_005_protocol.json \
  --protocol-sha256 bb6b8eed518b713bce5c2ea51b2dddc8f5193729c9025dc3f421c28a20f5fc0a \
  --data-root ../datasets/public/AIT-ADS --out ml/artifacts/v2/ait-dev-005 \
  --selection-sha256 "$selection_hash" \
  > ml/artifacts/v2/ait-dev-005-release-test.log 2>&1 < /dev/null &
tail -f ml/artifacts/v2/ait-dev-005-release-test.log
```

Pha 2 hoàn tất khi log in `completed; test scores SHA-256` và `execution.json` là `completed`. Đầu ra gồm `test.sqlite`, `test_scores.sha256`, `metrics.json`, `report.md` và `model_card.md`. Dấu `test_release.json` xuất hiện ngay đầu pha, trước lúc có kết quả.

## Rủi ro và điều kiện dừng

- Sai hash/tham số/runtime/checksum, output select đã tồn tại, code/registry/model/scale đổi sau lúc chọn hoặc RSS chạm 4 GiB đều chặn tiến trình. Workload@80% không đo được trên validation cũng dừng vì giao thức chưa quy định lựa chọn thay thế.
- Nếu lỗi sau khi tạo marker, lượt mở đã tiêu thụ. Giữ nguyên artifact và log để chẩn đoán. Nếu lỗi trước khi ghi hash điểm, parser nhãn test chưa được gọi.
- SQLite làm việc trong AIT_SCRATCH hoặc ~/.cache/siem-ml-scratch trên filesystem Linux. Runner xuất bằng VACUUM INTO, fsync và rename nguyên tử.
- Các test scenario đã được quan sát ở giai đoạn trước. Run lab mới để đánh giá holdout nằm ngoài runner.

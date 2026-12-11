# Lab holdout

## Chuẩn bị

- Xác nhận `bash ml/deploy/lab/soc_status.sh` trên WSL và lưu báo cáo trạng thái.
- Kiểm tra từ Kali, sau đó ghi UTC khi bắt đầu và kết thúc từng phase của dữ liệu đã thu. Dùng lưu lượng kiểm tra dưới đây khi xác minh và ghi nhận nó là kiểm tra kết nối.

```bash
date -u +%FT%TZ
ping -c 4 192.168.56.20
date -u +%FT%TZ
```

- Dành một cửa sổ riêng và giữ nguyên bundle, protocol, rule và ngưỡng AI trong suốt quá trình đánh giá. Ghi nguồn dữ liệu, IP/agent, thời gian UTC, mốc offset đồng hồ, và các phase đã quan sát trong dữ liệu. Giữ cả khoảng có cảnh báo nền.
- Tạo `ml/artifacts/v2/lab-holdout/phases.csv` từ phase có ground truth độc lập. Chép đúng header `scenario,attack,start,end`, dùng `lab` trong cột scenario và thời gian Unix UTC theo giây trong hai cột cuối. Các phase phải nằm trọn trong cửa sổ đánh giá và không chồng lấn. Lệnh ping ở trên phục vụ kiểm tra pipeline, không phải ground truth cho đánh giá phát hiện hành vi tấn công.

## Tính chỉ số trên WSL

Indexer dùng cổng loopback trên máy Windows và HTTPS qua CA trong mạng Docker. Từ thư mục repo trong WSL, chạy lệnh dưới với mốc UTC của lần thu thực tế. Script chỉ gửi truy vấn tìm kiếm, đọc cả index Wazuh lẫn index AI.

```bash
source ml/deploy/lab/soc_common.sh
load_indexer_env
lab_python -B /app/ml/deploy/lab/holdout_eval.py \
  --start "$HOLDOUT_START_UTC" --end "$HOLDOUT_END_UTC" \
  --phases /app/ml/artifacts/v2/lab-holdout/phases.csv --agent-id 001 \
  > ml/artifacts/v2/lab-holdout/result.md
```

Chỉ số dùng `ait_behavior_metrics.Evaluation`. Mẫu số recall gồm phase có cảnh báo đã đối chiếu. Critical lane được xét trước và tính vào workload. A xếp theo mức rule, số cảnh báo thành viên, thời điểm mở và ID. G theo thứ tự Dashboard. Chạy khi AI đã xử lý đến cuối cửa sổ và lưu thời điểm truy vấn vì snapshot incident có thể tiếp tục thay đổi.

# Triển khai Behavioral AI cấu hình G

Cấu hình G đọc `alerts.json` của Wazuh Manager, chấm Isolation Forest theo tiền tố phiên tác nhân và cập nhật các index AI riêng. Các thao tác dưới đây do quản trị viên thực hiện trên máy Wazuh. Smoke dùng FileSink và HTTP loopback.

## 1. Cài runtime, tạo user và chép bundle

Từ root bản checkout đã duyệt trên Linux, dùng Python 3.12.3 đã cài trên máy. Nếu runtime hiện ở `~/.cache/ait-v2-runtime-20261209-001`, dùng Python 3.12.3 của runtime đó để tạo venv tại vị trí mà systemd có thể đọc. Chép bản cài Python nền ra đường dẫn hệ thống nếu nó chỉ tồn tại trong home cá nhân.

```bash
python3.12 -c 'import sys; assert sys.version_info[:3] == (3, 12, 3)'
getent passwd siem-ai >/dev/null || sudo useradd --system --user-group \
  --home-dir /var/lib/siem-ai --shell /usr/sbin/nologin siem-ai
sudo install -d -m 0755 /opt/siem-ai/ml /etc/siem-ai
sudo install -d -o siem-ai -g siem-ai -m 0700 /var/lib/siem-ai
sudo python3.12 -m venv /opt/siem-ai/runtime
sudo /opt/siem-ai/runtime/bin/python -m pip install -r ml/requirements.txt
sudo cp -a ml/src ml/deploy /opt/siem-ai/ml/
sudo install -d -m 0755 /etc/siem-ai/artifacts/models/session
sudo install -m 0644 ml/artifacts/v2/ait-dev-006/{selection.json,selection.sha256} /etc/siem-ai/artifacts/
sudo install -m 0644 ml/artifacts/v2/ait-dev-006/models/session/{model.joblib,scale.joblib} /etc/siem-ai/artifacts/models/session/
sudo install -m 0644 ml/deploy/config.example.json /etc/siem-ai/config.json
```

Chỉnh `namespace` thành tên ổn định và duy nhất của instance. Xác nhận file log thật và file sau rotation đọc được bằng nhóm `wazuh`. Service cần đọc log, ghi thư mục trạng thái riêng và ghi đúng hai index AI.

```bash
sudo -u siem-ai -g wazuh test -r /var/ossec/logs/alerts/alerts.json
cd /etc/siem-ai/artifacts
printf '%s  selection.json\n' "$(cat selection.sha256)" | sha256sum --check -
sha256sum models/session/model.joblib models/session/scale.joblib
```

Đối chiếu hai SHA cuối với `assets.model` và `assets.scale` trong `selection.json`. Service cũng kiểm tra lại cả ba SHA, protocol 006 và quyết định G trước khi mở log.

## 2. Cấu hình TLS và tài khoản

Tạo `/etc/siem-ai/env` bằng `sudoedit`, quyền 0600, nằm ngoài repo. Đặt `WAZUH_INDEXER_URL` (HTTPS), `WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASSWORD`, `WAZUH_INDEXER_CA`. File CA phải đọc được bởi service. Dùng tài khoản runtime chỉ có quyền ghi các index AI và lập index nếu cần. Tài khoản dùng để cài template và import có thể được cấp riêng theo quyền quản trị tương ứng.

Để import, thiết lập thêm `WAZUH_DASHBOARD_URL` (HTTPS). Nếu Dashboard dùng CA riêng, đặt `WAZUH_DASHBOARD_CA`. Có thể đặt `WAZUH_DASHBOARD_TENANT` và `WAZUH_DASHBOARD_IMPORT_PATH=/api/saved_objects/_import` nếu endpoint Dashboard trực tiếp không có tiền tố `/_dashboards`. Script mặc định dùng đường dẫn `/_dashboards/api/saved_objects/_import`, multipart và header `osd-xsrf`. [OpenSearch Saved Objects API](https://docs.opensearch.org/latest/dashboards/management/saved-objects-api/)

## 3. Cài template, import Dashboard, bật service

```bash
sudo bash -c 'set -a; . /etc/siem-ai/env; set +a; bash /opt/siem-ai/ml/deploy/install_templates.sh'
sudo bash -c 'set -a; . /etc/siem-ai/env; set +a; bash /opt/siem-ai/ml/deploy/import_dashboards.sh'
sudo install -m 0644 /opt/siem-ai/ml/deploy/siem-ai.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now siem-ai
sudo journalctl -u siem-ai -f
```

Template mới tự áp dụng khi tạo index mới. Nếu `wazuh-ai-incidents` hoặc index ngày đã được tạo với mapping strict cũ, dùng Dev Tools để bổ sung các trường G từ `template.mappings.properties` qua `PUT /<index>/_mapping` trước khi bật service. Giữ lại các trường D và kiểm tra xung đột kiểu. Sau khi Indexer nhận dữ liệu, refresh field list của hai index pattern nếu Dashboard chưa liệt kê trường mới. Saved Objects có một hàng đợi, bốn biểu đồ Vega và dashboard tổng hợp. [OpenSearch Vega](https://docs.opensearch.org/latest/dashboards/visualize/visualize-app/vega/)

## 4. Kiểm tra và rollback

```bash
sudo systemctl status siem-ai
sudo cat /var/lib/siem-ai/health.json
```

Trong Dev Tools, kiểm tra số tài liệu và thứ tự hàng đợi.

```text
GET /wazuh-ai-alerts-*/_count
{"query":{"term":{"configuration":"G"}}}

GET /wazuh-ai-incidents/_search
{"size":10,"query":{"term":{"configuration":"G"}},"sort":[{"ai.priority_key":"desc"},{"session_anomaly_max":"desc"},{"first_seen":"asc"},{"campaign_id":"asc"}]}
```

Health JSON cập nhật mỗi 30 giây theo cấu hình mẫu, gồm alert/s, độ trễ so với event mới nhất, trạng thái outbox, số document có lỗi Bulk, percentiles latency từ tối đa 10.000 alert gần đây và RSS. Khi backlog vượt ngưỡng, kiểm tra log, quyền Indexer, TLS và trạng thái dead-letter.

Muốn chạy khô, sao chép config, đặt `sink` thành `file`, dùng scratch riêng và đường dẫn `sink_dir` mong muốn. Chạy lệnh module bằng runtime trên dưới user `siem-ai`, hoặc đổi config của unit rồi restart. Chạy khô dùng ledger riêng giúp việc xem trước không đánh dấu sent trong ledger của Indexer. Rollback bằng `sudo systemctl disable --now siem-ai`. Giữ checkpoint/outbox nếu dự định khôi phục cùng instance. Các index AI tách khỏi index Wazuh gốc.

## Trường ưu tiên và giải thích

Incident dùng `priority_key = critical × 1.000.000 + severity_max × 1.000 + round(session_anomaly_max × 9,99)`, với severity là level Wazuh nguyên. Dashboard sort giảm theo key và anomaly chưa làm tròn, sau đó tăng theo `first_seen` và `campaign_id`. Bước anomaly phụ xử lý va chạm do làm tròn, giữ đúng thứ tự G. Campaign ID có namespace và suffix số đệm bằng 0.

Band ưu tiên lần lượt là critical, high (level ≥10), elevated (điểm phiên ≥ p99 của điểm calibration đã đổi thang) và normal. Band dùng để hiển thị. Bộ bundle đã khóa chỉ lưu phân phối điểm IF tổng. Nếu có tham chiếu **đúng mẫu calibration** cho từng feature, khai báo `feature_percentiles` gồm `path` và `sha256` trong config. JSON tham chiếu có `model_sha256`, `scale_sha256`, `population` và `features` ánh xạ tên feature sang danh sách mẫu. Service kiểm provenance và lấy tối đa ba mid-rank cao nhất. Với bundle hiện tại, `ai.reasons=[]` và `ai.reasons_available=false`; các đặc trưng chính vẫn có trong alert.

Chỉ dùng `--insecure-lab` khi cần kiểm tra mock hoặc lab. Service ghi cảnh báo và chỉ cho HTTP không mã hóa trên loopback. Production dùng HTTPS và CA với xác minh mặc định.

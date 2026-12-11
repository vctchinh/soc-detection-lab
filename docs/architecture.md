# Kiến trúc SIEM lab

```mermaid
flowchart LR
    Kali["Kali · 192.168.56.30"] -->|Host-only| Victim["Ubuntu victim · 192.168.56.20"]
    Victim -->|Suricata EVE và audit log| Agent["Wazuh agent 001"]
    Agent -->|192.168.56.1:12514 TCP| Manager["Wazuh Manager 4.14.11"]
    Manager -->|Filebeat| Indexer["Indexer · wazuh-alerts-*"]
    Manager -->|alerts.json · volume chỉ đọc| AI["Behavioral AI · G"]
    AI -->|HTTPS · bulk| IndexerAI["Indexer · wazuh-ai-alerts-* và wazuh-ai-incidents"]
    Indexer --> Dashboard["Dashboard"]
    IndexerAI --> Dashboard
```

Project Docker `soc-local` sử dụng bộ Wazuh 4.14.11 để đồng nhất với agent và bộ decoder đang kiểm thử. Manager dùng `wazuh/rules/local_rules.xml` qua bind mount chỉ đọc. Trên victim, Suricata bắt gói Host-only và ghi EVE vào `/var/log/suricata/eve.json`. Agent thu thêm `/var/log/audit/audit.log` khi auditd được cài và cấu hình. Card NAT của victim phục vụ đường SSH quản trị qua Windows.

| Điểm truy cập | Cổng |
| --- | --- |
| Agent → Manager, Windows Host-only | `192.168.56.1:12514/tcp` |
| Đăng ký agent, Windows Host-only | `192.168.56.1:12515/tcp` |
| SSH quản trị victim, Windows loopback | `127.0.0.1:2222` |
| Indexer, Windows loopback / mạng Docker | `127.0.0.1:19200` / `https://wazuh.indexer:9200` |
| Dashboard, Windows loopback / mạng Docker | `127.0.0.1:18443` / `https://wazuh.dashboard:5601` |
| Manager API, Windows loopback | `127.0.0.1:15500` |

Service `soc-local-ai` đọc volume log của Manager, dùng bundle G đã đóng băng, giữ checkpoint và outbox riêng trong `~/siem-ai/state-indexer`. Wazuh tiếp tục ghi index cảnh báo gốc qua Filebeat. AI ghi alert đã chấm và incident vào các index AI riêng.

## Dashboard AI

Trên WSL, sau khi khai báo thông tin đăng nhập Indexer trong `~/siem-ai/env` quyền `0600`, chạy công cụ cài đặt bằng runtime của lab:

```bash
source ml/deploy/lab/soc_common.sh
load_indexer_env
export WAZUH_DASHBOARD_URL=https://wazuh.dashboard:5601
export WAZUH_DASHBOARD_IMPORT_PATH=/api/saved_objects/_import
lab_python -B /app/ml/deploy/deploy_assets.py templates
lab_python -B /app/ml/deploy/deploy_assets.py dashboards
bash ml/deploy/lab/soc_up.sh
```

Từ Windows, tên HTTPS khớp chứng chỉ là `https://wazuh.dashboard:18443`. Ánh xạ `wazuh.dashboard` vào `127.0.0.1` và tin cậy CA lab `config/wazuh_indexer_ssl_certs/root-ca.pem` của stack. Sau khi đăng nhập, mở saved search **Hàng đợi ưu tiên AI** sau khi import thành công.

`soc_up.sh` ưu tiên `WAZUH_AI_WRITER_USER` và `WAZUH_AI_WRITER_PASSWORD` trong env cho riêng container AI. Công cụ cài assets và kiểm số liệu tiếp tục dùng tài khoản quản trị hoặc tài khoản đọc được khai báo qua `WAZUH_INDEXER_*`. Giữ cả hai bộ thông tin trong file env quyền `0600`.

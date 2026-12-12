# SOC Detection Lab

Home lab mô phỏng SOC để minh họa luồng từ phát hiện đến điều tra. **Suricata** phát cảnh báo mạng. **Wazuh** thu thập cảnh báo từ host và Suricata, áp dụng rule tương quan và lưu dữ liệu để analyst kiểm tra. Hai pipeline ML đọc bản sao cảnh báo và ghi kết quả riêng cho demo. [Kiến trúc lab](docs/architecture.md) · [Rules Wazuh](wazuh/rules/local_rules.xml) · [Rules Suricata](suricata/local.rules)

## Hai pipeline ML

- **Base AI V1 · Behavior Classification.** Supervised classification theo taxonomy Interval và Annotation, có feature ngữ nghĩa, lịch sử hành vi và open-set rejection. Frozen Interval và Annotation là baseline. Semantic Annotation D Extra Trees là ứng viên thử nghiệm. Đánh giá local còn giới hạn về độ đại diện và số mẫu dương. [Tổng kết V1](ml/reports/BASE_AI_V1_CONSOLIDATED_EVALUATION_REPORT.md)
- **Base AI V2 · Anomaly Detection.** Isolation Forest và ECDF đo độ khác thường. H-G2 Pooled Host đã chạy live ở `EXPERIMENTAL_SHADOW_MODE`. Wazuh Severity vẫn quyết định ưu tiên. Gate ranking chính thức chưa được thông qua và Network chưa được kiểm chứng live. Semantic Context được xuất riêng. [Tổng kết V2](ml/reports/BASE_AI_V2_CONSOLIDATED_FINAL_REPORT.md)

## Bắt đầu trên máy mới

Sau khi branch pre-integration có trên GitHub, clone trực tiếp branch chứa cả V1 và V2.

```bash
git clone --branch chore/pre-integration-cleanup https://github.com/vctchinh/soc-detection-lab.git
cd soc-detection-lab
```

Dùng Linux/WSL với Python 3.12.3, tạo `.venv` và cài `ml/requirements.txt`. Từ clone sạch có thể huấn luyện V1 bằng **AIT-ADS** và chạy pilot V2 DNS bằng **AIT-ADS + AIT-LDS v2.1** tải từ nguồn phát hành. V2 Host Adaptation cần acquisition Wazuh riêng, review và checkpoint theo protocol. Với quyền truy cập gói frozen, có thể phục hồi bundle đã pin rồi chạy inference offline trên Manager JSONL. [Cài đặt, dữ liệu, huấn luyện và kiểm thử](ml/README.md) · [Model Artifact Catalog](MODEL_ARTIFACT_CATALOG.md)

Giai đoạn tiếp theo là **Local SOC Web** cho demo đồ án. Giao diện dự kiến hiển thị cảnh báo gốc, mức ưu tiên Wazuh, nhãn/abstain V1 và kết quả V2 shadow cạnh nhau.

## Cấu trúc repository

| Đường dẫn | Nội dung |
| --- | --- |
| `wazuh/`, `suricata/` | Rules và cấu hình mẫu của SIEM và IDS |
| `ml/src/siem_ml/`, `ml/configs/`, `ml/tests/` | Pipeline, config và tests V1 |
| `ml/v2/{src,tools,config,tests}/` | Pipeline, công cụ và tests V2 |
| `ml/experiments/` | Semantic V1, các nghiên cứu bổ trợ và prototype Semantic Context V2 |
| `docs/`, `ml/reports/` | Kiến trúc và hai báo cáo tổng kết. Công cụ dưới `ml/reports/tools/` vẫn đi cùng source. |
| `../datasets/`, `ml/artifacts/`, `ml/outputs/` | Dữ liệu, bundle và kết quả chạy được lưu riêng ngoài Git |

## Kiến trúc
![Architecture](docs/screenshots/day6/soc-dashboard.png)
- Máy lab dùng để tạo tình huống đối chứng.
- Ubuntu chạy Wazuh Agent và Suricata.
- Wazuh Manager, Indexer và Dashboard có thể chạy trong Docker.

## Tinh nang chinh
- Phat hien da tang: recon -> port scan -> brute force -> account takeover
- Custom rules phan tang muc do 7/10/12/14 (thay cho muc 3 phang cua Suricata)
- Anh xa MITRE ATT&CK tren tung alert
- Luat tuong quan da nguon: brute force + dang nhap thanh cong -> canh bao chiem tai khoan
- Dashboard SOC tu dung, export duoc ra .ndjson

## Anh xa MITRE ATT&CK

| Giai doan | Technique | Rule ID | Level |
|-----------|-----------|---------|-------|
| Remote System Discovery | T1018 | 100101 | 7 |
| Network Service Scanning | T1046 | 100102 | 10 |
| Brute Force (NIDS) | T1110 | 100103 | 12 |
| Brute Force (HIDS) | T1110.001 | 100110 | 12 |
| Account Takeover | T1078, T1021.004 | 100111 | 14 |
| HTTP GET Beaconing (Periodic Polling) | T1071.001 | 100001 | 12 |
| C2 Header Steganography | T1001.002 | 100002 | 12 |
| Persistence: Crontab modification by unexpected process | T1053.003 | 100201 | 12 |
| Persistence: User crontab modification via crontab command | T1053.003 | 100202 | 7 |
| Execution: Non-interactive shell spawned | T1059.004 | 100203 | 12 |
| Execution: Repeated non-interactive shell from same parent | T1059.004, T1102.002 | 100204 | 15 |
| Defense Evasion: Ephemeral .tmp credential staging | T1027 | 100205 | 8 |
| Command and Control: Suricata googleapis beacon | T1102.002 | 100206 | 14 |
| Command and Control: Suricata Drive REST API polling | T1102.002, T1071.001 | 100207 | 13 |
| Correlation: googleapis beacon + shell spawn on same host | T1102.002, T1059.004, T1071.001 | 100210 | 15 |
| Correlation: googleapis beacon + crontab persistence | T1102.002, T1053.003 | 100211 | 15 |
## Tái lập lab

Repository lưu rules và cấu hình mẫu. Cấu hình triển khai và dữ liệu của môi trường lab do nhóm vận hành quản lý riêng. Các tham chiếu evidence trong báo cáo tổng kết trỏ tới hồ sơ nghiên cứu local. [Kiến trúc](docs/architecture.md) · [Huấn luyện và inference](ml/README.md) · [Phục hồi bundle và evidence](MODEL_ARTIFACT_CATALOG.md)

## Bai hoc rut ra
- Vi sao tach custom rule khoi ruleset goc (chuan doanh nghiep)
- Cach debug rule bang wazuh-logtest, bay field-name phang vs data.*
- Cach viet luat tuong quan da su kien (if_matched_sid + same_source_ip)

## Tac gia
VoChinh - 2026

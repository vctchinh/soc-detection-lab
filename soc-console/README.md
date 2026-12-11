# SOC Console

Giao diện nội bộ tiếng Việt cho Wazuh 4.14.11 và AI cấu hình G trong lab `soc-local`. HTTPS được publish trên `127.0.0.1:18080`. Console dùng một tài khoản, phiên 8 giờ, CSRF cho mọi POST và giới hạn 5 lượt đăng nhập mỗi phút.

## Cài đặt trên WSL

Chạy từ thư mục gốc repo trong Ubuntu WSL, nơi lab hiện dùng `~/siem-ai/`. Cần Docker Compose hỗ trợ `env_file.format: raw`, Python 3 và OpenSSL. Stack Wazuh cần đang chạy trên mạng Docker `soc-local_default`.

### 1. Tạo env riêng

```bash
install -d -m 700 ~/soc-console ~/soc-console/data
test -f ~/soc-console/env || install -m 600 soc-console/env.example ~/soc-console/env
chmod 600 ~/soc-console/env
if [ ! -e ~/soc-console/triage.db ] && [ ! -L ~/soc-console/triage.db ]; then
  ln -s data/triage.db ~/soc-console/triage.db
fi
nano ~/soc-console/env
python3 soc-console/scripts/generate_login.py
```

Điền `WAZUH_INDEXER_USER` và `WAZUH_INDEXER_PASSWORD` từ `~/siem-ai/env`, `WAZUH_API_USER` (mặc định `wazuh-wui`), `WAZUH_API_PASSWORD` và tên `SOC_CONSOLE_USER`. Env dùng giá trị thô, vì vậy nhập trực tiếp phần sau dấu `=`, không bao ngoài bằng dấu nháy. Script hỏi mật khẩu Console hai lần qua terminal và ghi hash PBKDF2-SHA256 cùng khóa phiên ngẫu nhiên vào env. Chạy lại script sẽ thay mật khẩu và khóa phiên. Thay đổi có hiệu lực sau khi tạo lại container.

Tài khoản Indexer cần quyền tìm trên ba index/pattern được nêu dưới đây. Manager cần quyền đọc agent và SCA. HTTP tới Wazuh chạy trong backend và thông tin đăng nhập upstream chỉ nằm trong env của server.

### 2. Tạo TLS

```bash
test -f ~/soc-console/tls/server.crt || bash soc-console/scripts/create_tls.sh
test -f ~/soc-console/tls/manager-ca.pem || bash soc-console/scripts/trust_manager.sh
certutil.exe -user -addstore Root "$(wslpath -w "$HOME/soc-console/tls/ca.crt")"
```

Lệnh `certutil.exe` thêm **CA riêng của Console** vào kho Root của tài khoản Windows cho Chrome/Edge. Có thể mở tệp `ca.crt` trong Windows và nhập vào *Current User → Trusted Root Certification Authorities*. Chứng chỉ frontend có SAN `localhost` và `127.0.0.1`. Khóa CA riêng ở WSL và chỉ khóa server được mount vào Console. Giữ CA đã tạo ở ngoài repo.

Manager API trên lab đang chạy dùng chứng chỉ self-signed có SAN `localhost`. Script đọc riêng chứng chỉ công khai từ container Manager, kiểm tra chữ ký và tên rồi lưu thành `manager-ca.pem`. Console kết nối qua tên Docker `wazuh.manager` và kiểm tra TLS với SNI `localhost`. Nếu Manager dùng chuỗi CA khác, đặt CA công khai đúng vào `~/soc-console/tls/manager-ca.pem` và đặt `SOC_MANAGER_TLS_NAME` theo SAN thực tế. Sau khi Manager thay chứng chỉ, cập nhật tệp tin cậy và tạo lại Console. `SOC_MANAGER_INSECURE=0` là mặc định. Chỉ khi không thể thiết lập CA/SAN cho Manager thì `SOC_MANAGER_INSECURE=1` mới bỏ xác minh của riêng kết nối Manager. [Tài liệu TLS của Wazuh Server API](https://documentation.wazuh.com/current/user-manual/api/securing-api.html)

### 3. Khởi động, cập nhật và gỡ

```bash
export SOC_UID="$(id -u)" SOC_GID="$(id -g)"
docker compose -f soc-console/compose.console.yml up -d --build
docker compose -f soc-console/compose.console.yml ps
```

Mở [https://localhost:18080](https://localhost:18080) và đăng nhập. Console chạy bằng UID/GID của tài khoản WSL, với mặc định 1000:1000. Chọn tài khoản WSL thường để container chạy non-root. Compose mặc định tìm CA Indexer tại `wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/root-ca.pem` tính từ thư mục gốc repo. Nếu lab đặt khác, export `SOC_INDEXER_CA_FILE` với đường dẫn tuyệt đối. AI health mặc định lấy từ `~/siem-ai/state-indexer/health.json`. Đặt `SOC_AI_STATE_DIR` nếu worker dùng thư mục state khác. Thư mục state được gắn chỉ đọc để Console thấy các lần worker thay thế tệp health theo kiểu atomic.

Nếu Docker Desktop không tải được PyPI, có thể chuẩn bị wheel cho Python 3.12 Linux x86-64 trên máy host rồi chạy lại lệnh build. Thư mục wheel được Git bỏ qua.

```bash
python3 -m pip download --only-binary=:all: \
  --platform manylinux_2_17_x86_64 --platform manylinux2014_x86_64 \
  --python-version 3.12 --implementation cp --abi cp312 \
  -r soc-console/requirements.txt -d soc-console/.wheelhouse
```

Để cập nhật mã hoặc luật XML đang hiển thị, chạy lại `up -d --build`. Để áp dụng env hoặc chứng chỉ mới, thêm `--force-recreate`. Có thể kiểm tra khởi động bằng `docker compose -f soc-console/compose.console.yml logs --tail=50`.

```bash
docker compose -f soc-console/compose.console.yml down
```

Lệnh trên gỡ container Console. SQLite, env và TLS nằm trong `~/soc-console` để có thể dùng lại. Khi dừng hoặc gỡ Console, thao tác với project `soc-console` và tránh dùng `down -v` với project Wazuh.

## Sử dụng

| Trang | Nội dung |
| --- | --- |
| Tổng quan | Chọn 1 giờ, 24 giờ (mặc định), 7 ngày hoặc khoảng tùy chọn rồi bấm **Áp dụng**. Số alert theo level, incident G theo band và mức giảm `1 − số incident / số alert gốc` dùng chung khoảng này, với `last_seen` cho incident và `timestamp` cho alert. Mức giảm hiển thị trống nếu mẫu số bằng 0 hoặc thiếu nguồn dữ liệu. Trạng thái agent, độ trễ, backlog và lỗi bulk của AI được lấy tại thời điểm tải. |
| Hàng đợi AI | Lọc incident có khoảng hoạt động giao với cửa sổ đã chọn, theo band, host, IP nguồn hoặc triage. Mặc định mở trang này. Thứ tự gồm `ai.priority_key` giảm dần, `session_anomaly_max` giảm dần, `first_seen` và `campaign_id` tăng dần. |
| Chi tiết incident | Timeline theo thời điểm alert AI, kèm alert gốc ghép qua `alert_id → id`, MITRE và giải thích năm đặc trưng phiên. Triage đi từ Mới sang Đang xử lý, sau đó Đã xử lý hoặc Dương tính giả. Lịch sử mới nhất hiển thị người xử lý, giờ cập nhật và ghi chú. |
| Tìm alert | Khoảng thời gian, agent, ID luật, level tối thiểu, IP nguồn, MITRE và cụm từ trong `full_log`. Từ khóa dùng tìm cụm từ qua bộ phân tích của Indexer. |
| Agent | ID, tên, IP, trạng thái, phiên bản và keepalive. Chi tiết có 10 alert gần nhất và tối đa 100 tóm tắt SCA của agent. |
| Luật & MITRE | Mô tả, level, technique ID từ `wazuh/rules/local_rules.xml` và số hit trong 24 giờ/7 ngày. Xem bảng ánh xạ trong [README của lab](../README.md#anh-xa-mitre-attck). |
| Holdout lab | Nhập cửa sổ đánh giá và các mốc của từng bước đã ghi nhận theo [checklist holdout](../ml/deploy/lab/LAB_HOLDOUT_CHECKLIST.md). Hiển thị Recall@10/20/50, Workload@80% của A và G cùng coverage. Xuất Markdown. |
| Tác nhân | Gom theo IP nguồn, dùng host cho incident thiếu nguồn. Bấm tác nhân để xem timeline phân trang, các giai đoạn và số alert theo MITRE. Mốc giai đoạn ưu tiên alert có bằng chứng, dùng mốc mở incident liên quan khi thiếu chi tiết. |
| Chỉ số triage | Chọn thời gian và band. MTTA đo từ mở đến tiếp nhận, MTTR từ tiếp nhận đến kết luận. FP@10/20/50 chia số incident đã gắn nhãn dương tính giả cho toàn bộ incident trong top K thực có của hàng đợi. Xuất CSV và Markdown. |

Thời gian nhập/hiển thị theo múi giờ của trình duyệt. API dùng thời gian có timezone, cửa sổ tối đa 30 ngày và không tính mốc kết thúc. Hai nút **Xuất CSV** dùng bộ lọc đã áp dụng, lấy tối đa 10.000 dòng và mã hóa UTF-8 có BOM. Trạng thái và lịch sử triage ghi vào SQLite riêng, truy cập ở `~/soc-console/triage.db`.

Tổng quan và Hàng đợi AI có **Tự làm mới mỗi 30 giây**. Console giữ bộ lọc, trang và vị trí cuộn khi làm mới, tạm dừng trong tab ẩn hoặc khi bạn sửa form, đọc chi tiết hay chọn incident để triage hàng loạt. Nhãn **MỚI** và số trên tiêu đề tab dựa vào mã incident đã xem trong trình duyệt. Trong cùng hai trang, bấm **Bật thông báo** để cấp quyền thông báo hệ điều hành. Banner trong Console hiển thị incident mới thuộc band Nghiêm trọng hoặc Cao.

Trong chi tiết incident, **Vì sao AI ưu tiên** lấy alert thành viên có điểm bất thường cao nhất và so với phân phối G trong 7 ngày. Các đặc trưng cần ít nhất 500 bản ghi có giá trị để hiển thị phân vị. Giải thích mang tính mô tả, không phải xác suất tấn công. Template hiện lưu `s_families`, `s_ports`, `s_stage_max`, `s_burst`, `s_max_rank5`. Ba trường `s_hosts`, `s_stage_ups`, `s_rate_per_min` xuất hiện trong danh sách chưa có dữ liệu nếu alert thiếu chúng.

Triage hỗ trợ gán người phụ trách, lọc **Của tôi** và xử lý nhiều incident trong một giao dịch. Cơ sở dữ liệu tự nâng lên schema 1. Mốc tiếp nhận và kết luận của dữ liệu cũ lấy từ lịch sử. Khi bản ghi cũ thiếu mốc mở, Console đọc `first_seen` từ incident. Tổng quan lấy mẫu health 30 giây/lần, giữ 7 ngày, vẽ 24 giờ gần nhất theo nhóm 5 phút. Tốc độ doc AI dựa vào `scored_at`. P95 đọc → gửi lấy từ worker và template hiện chưa có timestamp ingest để đo độ trễ đầu-cuối.

### Discover, webhook và ngưỡng health

| Biến env | Mặc định và cách dùng |
| --- | --- |
| `SOC_WAZUH_DASHBOARD_PUBLIC_URL` | `https://wazuh.dashboard:18443`. Dùng địa chỉ HTTPS mà trình duyệt truy cập được và khớp chứng chỉ Dashboard. Trên máy Windows của lab, tên `wazuh.dashboard` ánh xạ tới loopback. |
| `SOC_WEBHOOK_URL` | Trống, tắt. Nhập URL HTTPS của đích nhận để gửi incident critical/high khi Console đang chạy. |
| `SOC_WEBHOOK_CHAT_ID` | Dùng với Telegram. Đặt `SOC_WEBHOOK_URL` tới phương thức `sendMessage` của bot và điền ID chat. |
| `SOC_AI_LAG_WARN`, `SOC_AI_LAG_CRITICAL` | 60 và 300 giây. |
| `SOC_AI_BACKLOG_WARN`, `SOC_AI_BACKLOG_CRITICAL` | 1.000 và 10.000 tài liệu outbox. |
| `SOC_AI_HEALTH_STALE` | 120 giây kể từ lần cập nhật health. |

Thay đổi env cần tạo lại container. Webhook dùng `content` cho Discord, `text` cho Slack/đích tương thích và `chat_id` + `text` cho Telegram. Payload chỉ chứa band, level, nguồn, host, số alert và liên kết Console. Link loopback mở được trên máy lab. Worker kiểm tra tối đa mỗi 30 giây, thử lại tối đa 3 lần sau lần gửi đầu và ghi kết quả vào SQLite để tránh gửi lặp. [Discord](https://github.com/discord/discord-api-docs/blob/main/developers/resources/webhook.mdx) · [Slack](https://api.slack.com/messaging/webhooks) · [Telegram](https://core.telegram.org/bots/api#sendmessage)

## Phạm vi và kiểm thử

- Indexer chỉ nhận truy vấn `_search` do backend xây cho `wazuh-alerts-4.x-*`, `wazuh-ai-alerts-*` và `wazuh-ai-incidents`. Manager nhận `POST /security/user/authenticate` để lấy JWT, cùng các lệnh đọc `GET /agents` và `GET /sca/{agent_id}`. [Đặc tả Wazuh 4.14.11](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.11/api/api/spec/spec.yaml)
- AI phụ thuộc hai template trong [service/templates](../ml/src/siem_ml_v2/service/templates/). `search_after` giữ cửa sổ và bộ lọc theo cursor ký 30 phút, còn thứ tự có thể dịch chuyển khi index sống nhận cập nhật. [Phân trang OpenSearch](https://docs.opensearch.org/latest/search-plugins/searching-data/point-in-time/)
- Tìm alert có giới hạn 10.000 kết quả và thời hạn 10 giây cho mỗi lần tìm hoặc xuất. Hàng đợi và timeline cũng giới hạn 10.000 dòng. Holdout chạy một lượt mỗi lần và giới hạn 50 bước, 50.000 bản ghi đọc, 400 truy vấn và 60 giây đọc dữ liệu. Nếu lỗi giới hạn thì thu hẹp khoảng thời gian và chạy lại. Thứ hạng Holdout dùng snapshot incident ở lúc đọc.
- Tổng quan cache 15 giây, phân vị cache 10 phút. API thay đổi dùng `last_seen` cộng mốc cập nhật triage vì mapping incident hiện chưa lưu trường cập nhật riêng. Timeline tác nhân giới hạn 10.000 incident cho mỗi cửa sổ và lấy tối đa 200 alert chính mỗi trang để tính MITRE.
- Cổng web HTTPS giới hạn ở loopback. SQLite ghi nhật ký triage cho một tài khoản. Tiến trình dùng một worker, giới hạn đăng nhập giữ trong bộ nhớ và được đặt lại khi restart.
- Giao diện dùng HTML, CSS và JavaScript thuần. [Chart.js 4.5.1](https://github.com/chartjs/Chart.js/releases/tag/v4.5.1) và giấy phép MIT có sẵn trong `app/static/vendor/`.

```bash
python3.12 -m venv soc-console/.venv
source soc-console/.venv/bin/activate
python -m pip install -r soc-console/requirements.txt
PYTHONPATH=soc-console python -m unittest discover -s soc-console/tests -v
```

Khi env thật đã có, xác minh sau đăng nhập bằng cách mở `/api/overview`, `/api/incidents?limit=5` và `/api/agents` trên cùng origin. Ghi mã HTTP và số bản ghi hoặc lỗi đã lọc trong báo cáo. Xem [báo cáo triển khai và kiểm thử](../ml/reports/SOC_CONSOLE_REPORT.md).

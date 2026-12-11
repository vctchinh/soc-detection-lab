# Báo cáo SOC Console

Ngày kiểm tra 09/12/2026, giờ Việt Nam. Console được triển khai trong [soc-console](../../soc-console/README.md) cho Wazuh 4.14.11 và AI cấu hình G trên lab `soc-local`.

## Kết quả triển khai

- FastAPI, Uvicorn, HTTPX và Python 3.12. Frontend tiếng Việt dùng JavaScript thuần và Chart.js 4.5.1 lưu trong repo.
- Docker Compose publish `127.0.0.1:18080:8080` trên mạng ngoài `soc-local_default`. Container chạy non-root, rootfs chỉ đọc và có một thư mục dữ liệu SQLite ghi được.
- Tài khoản Console dùng PBKDF2-SHA256 với 600.000 vòng, cookie Secure / HttpOnly / SameSite Strict, CSRF cho mọi POST và giới hạn 5 lần đăng nhập mỗi phút. Script tạo hash và khóa phiên trực tiếp trong file env riêng.
- Backend tìm kiếm trên các index alert/incident đã định sẵn. Client Manager xác thực lấy JWT rồi đọc agent và SCA. Alert gốc và AI ghép theo ID. Band, thứ tự G và đặc trưng phiên dựa vào [hai template AI](../src/siem_ml_v2/service/templates/).
- Triage có người cập nhật, thời gian, ghi chú, lịch sử và kiểm tra phiên bản để xử lý yêu cầu đồng thời. Cơ sở dữ liệu truy cập qua `~/soc-console/triage.db`.
- Holdout gọi `lab_rows`, `rank` và `Evaluation` của bộ đánh giá hiện hữu. Console chuyển phần đọc Indexer sang client chỉ đọc của mình và trả bảng hoặc Markdown.

## Giao diện

| Trang | Kết quả kiểm tra với dữ liệu mock |
| --- | --- |
| Tổng quan | Hai biểu đồ alert theo level và incident theo band, số agent và tình trạng AI. Có thông báo riêng khi upstream lỗi. |
| Hàng đợi AI | Mở mặc định sau đăng nhập. Hiển thị các cột ưu tiên G, bộ lọc và phân trang có cursor ký. CSV tải được. |
| Chi tiết incident | Xem timeline, MITRE, log và đặc trưng phiên. Lưu ghi chú triage và thấy dòng mới trong lịch sử. |
| Tìm alert | Bộ lọc theo trường cho phép, tìm cụm từ trong log và xuất CSV. |
| Agent và chi tiết | Danh sách agent, liên kết đến agent, tóm tắt SCA và alert gần nhất. |
| Luật & MITRE | Danh sách luật XML, technique ID và số lần kích hoạt theo hai khoảng. |
| Holdout lab | Mẫu một bước có Recall@10/20/50 là 1/1 và Workload@80% là 1 cho cả A và G. Trình duyệt tải được Markdown. |

## Kiểm thử

- `PYTHONPATH=soc-console python -m unittest discover -s soc-console/tests -v` chạy trên Windows Python 3.11.6 và trong image Linux Python 3.12. Kết quả trong image:

  ```text
  Ran 9 tests in 2.703s
  OK
  ```

  Bộ test gồm sort G, bộ lọc và từ khóa literal, validate input, băm mật khẩu, chữ ký, CSRF, cookie, rate limit, MockTransport cho Indexer/Manager, lỗi 401/5xx/timeout, retry, JWT cache và làm mới, timeline, CSV, holdout, triage và quét dữ liệu nhạy cảm trong response. Starlette phát cảnh báo deprecation ở TestClient dùng HTTPX. Bộ test vẫn chạy thành công.
- `node --check` qua. Chromium headless qua đăng nhập, các trang, hai biểu đồ, triage, tải CSV/Markdown, viewport 390 px và đăng xuất, dùng HTTPS và MockTransport.
- `docker compose -f soc-console/compose.console.yml config --no-env-resolution --quiet` hợp lệ. Docker Desktop gặp timeout khi tải PyPI. Sau khi tải wheel Linux từ host theo hướng dẫn trong README, build image qua với `--network none`.
- Image khởi động với rootfs chỉ đọc và user `console` trên một cổng loopback tạm. HTTPS `/api/session` trả 200, cookie có Secure và SQLite khởi tạo trong mount dữ liệu thử.
- Xác minh TLS thật từ mạng `soc-local_default`, chỉ bắt tay TLS. Manager API xác minh chứng chỉ với SAN `localhost` qua TLS 1.3. Indexer xác minh CA của lab và tên `wazuh.indexer` qua TLS 1.2. Chứng chỉ frontend tạo thử xác minh được tên `localhost` và IP `127.0.0.1`. Khóa server và tệp chứng chỉ tin cậy Manager được tạo với quyền 0600.
- Đã chuẩn bị CA riêng, cặp chứng chỉ frontend và chứng chỉ công khai Manager trong `~/soc-console/tls/` trên WSL. Thư mục dữ liệu và đường dẫn SQLite cũng đã tạo. Bước nhập CA vào kho tin cậy của Windows được hướng dẫn trong README.

## Kiểm tra stack thật ngày 10/12/2026

Sau khi cấu hình env trên WSL, project Compose `soc-console` đã khởi động trên `127.0.0.1:18080`. CA Console đã được thêm vào kho Root của tài khoản Windows hiện tại. Từ Windows, trang chủ HTTPS trả 200 và API chưa đăng nhập trả 401.

Ba truy vấn dưới đây được kiểm trong phiên bản ứng dụng thử độc lập bên trong container, dùng cấu hình TLS, Indexer, Manager và health của lab thật. Phiên bản phục vụ trên cổng `18080` tiếp tục dùng luồng đăng nhập Console bình thường.

| API | Kết quả |
| --- | --- |
| `GET /api/overview` | HTTP 200. 552 alert, 21 incident G, 2 agent hoạt động và 0 mất kết nối. AI health ổn định. |
| `GET /api/incidents?limit=5` | HTTP 200. Trả 5 incident. |
| `GET /api/agents` | HTTP 200. Trả 2 agent. |

Các số liệu trên phản ánh thời điểm truy vấn. Console hỗ trợ một tài khoản, phụ thuộc mapping hiện hành và dùng phân trang trên index sống. Dữ liệu có thể cập nhật giữa các trang. Giới hạn tìm alert là 10.000 dòng và 10 giây. Chưa có kết quả holdout trên dữ liệu thật.

### Bộ chọn thời gian trên Tổng quan

Đã thêm các khoảng 1 giờ, 24 giờ, 7 ngày và khoảng tùy chọn tối đa 30 ngày. Alert theo level, incident theo band và mức giảm dùng chung mốc thời gian. Trạng thái agent và service AI lấy tại thời điểm tải. API giữ hai trường tổng 24 giờ cho yêu cầu dùng mặc định hoặc chọn 24 giờ.

10 bài kiểm thử Python 3.12 trong Docker đạt. Khi đọc stack thật, cả ba khoảng có sẵn và khoảng tùy chọn 12 giờ đều trả HTTP 200. Khoảng có thứ tự mốc đảo ngược trả HTTP 422.

## Nâng cấp 7 cải tiến – 10/12/2026

| Cải tiến | Cách hoạt động |
| --- | --- |
| Tự làm mới | Tổng quan và Hàng đợi AI có chu kỳ 30 giây, nhớ tùy chọn trong trình duyệt. Hàng đợi giữ bộ lọc, trang và vị trí cuộn. Nhãn MỚI, số trên tiêu đề tab và thời gian cập nhật hiển thị trên giao diện. |
| Giải thích G | Chi tiết chọn alert thành viên có điểm phiên cao nhất. Phân vị dùng mẫu G 7 ngày, cần 500 bản ghi có giá trị cho mỗi đặc trưng và cache 10 phút. Giao diện có tối đa ba câu mô tả và thanh phân vị. Hàng đợi có tooltip level và điểm phiên. [OpenSearch percentile ranks](https://docs.opensearch.org/latest/aggregations/metric/percentile-ranks/) |
| Tác nhân | Bảng gom theo nguồn hoặc host. Chi tiết có dải năm giai đoạn, lưới MITRE theo số alert, timeline incident phân trang và mẫu alert chính. Mốc giai đoạn có thể lấy từ mốc mở incident khi thiếu bằng chứng thời gian ở alert. |
| Cảnh báo nổi bật | Incident mới critical/high hiện banner có thể đóng. Thông báo hệ điều hành cần thao tác cấp quyền. Webhook tùy chọn gửi payload tối thiểu qua HTTPS, retry ba lần và ghi kết quả dedupe vào SQLite. |
| Triage | Hàng đợi có người phụ trách, Của tôi và cập nhật theo lô trong một giao dịch. Chi tiết hiển thị mốc mở, tiếp nhận và kết luận. Trang Chỉ số triage có trung vị/p90, FP@10/20/50, bộ lọc thời gian/band và tải báo cáo. |
| Wazuh Discover | Tìm alert, chi tiết incident và tác nhân có liên kết Discover mã hóa Rison. Windows đã có ánh xạ `wazuh.dashboard`. Endpoint HTTPS Discover trả 302 vào luồng đăng nhập Dashboard. |
| Sức khỏe pipeline | SQLite lấy mẫu 30 giây, giữ 7 ngày. Tổng quan có tốc độ alert/doc AI mỗi phút, lag, p95 đọc → gửi, backlog và lỗi bulk. Thẻ sức khỏe đổi màu theo ngưỡng env. |

Backend cập nhật `queries.py`, `models.py`, `triage.py`, `config.py`, `main.py` và các route hiện có. Thêm `cache.py`, `discover.py`, `monitor.py`, `stages.py`, `routes/investigation.py` và `routes/triage_metrics.py`. Frontend thêm `realtime.js`, `insights.js` và cập nhật HTML, CSS, `app.js`. Test mới ở `tests/test_upgrade.py`. Biến env và cách sử dụng nằm trong [README SOC Console](../../soc-console/README.md).

API mới gồm `GET /api/incidents/changes`, `GET /api/incidents/{id}/explain`, `GET /api/actors`, `GET /api/actors/{key}`, `POST /api/incidents/bulk-triage`, `GET /api/triage/metrics` và các biến thể `/csv`, `/md`, cùng `GET /api/health/pipeline`. `GET /api/overview` cache 15 giây. Các phép thử mock bám sát whitelist, giới hạn truy vấn, CSRF, luồng retry và dedupe.

### Kiểm thử và triển khai

- 18 bài test đạt trong Docker Python 3.12. Fixture schema 0 có dữ liệu xác nhận migration giữ nội dung và lịch sử. Lỗi trong một lô triage rollback toàn bộ lô.
- Chromium với dữ liệu mock qua các kiểm tra polling, dừng khi tab ẩn hoặc sửa form, banner và Notification, triage hàng loạt, giải thích, tác nhân, MITRE, Discover, chỉ số, CSV/Markdown và biểu đồ pipeline. Chromium dùng chứng chỉ thật mở trang đăng nhập ở cổng `18080`. Khi chưa đăng nhập, API changes trả HTTP 401 và phản hồi trang chính có CSP giới hạn nguồn trong origin.
- Bản sao SQLite trước nâng cấp được kiểm tra bằng `quick_check` trong `~/soc-console/backups/`. Container Console đã được build và tạo lại. Cơ sở dữ liệu live mở ở schema 1, bộ lấy mẫu đã ghi dữ liệu. Wazuh, Dashboard và AI tiếp tục chạy.

### Đọc stack thật

Các endpoint được gọi bằng tiến trình kiểm thử nội bộ, đọc Indexer và Manager từ bên trong container. Tại thời điểm kiểm tra:

| API | Kết quả |
| --- | --- |
| `GET /api/incidents/changes` | HTTP 200, 22 incident trong cửa sổ 7 ngày. |
| `GET /api/actors` | HTTP 200, trả 5 trong 7 tác nhân với `limit=5`. |
| `GET /api/actors/{key}` | HTTP 200, một tác nhân có 2 incident và 2 MITRE technique. |
| `GET /api/incidents/{id}/explain` | HTTP 200, 5 đặc trưng có giá trị, 3 câu mô tả, 3 trường thiếu. |
| `GET /api/overview` | HTTP 200, 553 alert và 22 incident trong 24 giờ, không có lỗi truy vấn. |
| `GET /api/health/pipeline` | HTTP 200, đã có mẫu timeline. Kiểm tra kế tiếp thấy 2 bản ghi SQLite. |
| `GET /api/triage/metrics` | HTTP 200, tính trạng thái cho 22 incident. |

Thẻ AI báo đỏ tại thời điểm kiểm tra vì watermark sự kiện cách thời điểm đọc khoảng 1.055 giây. File health mới 2 giây, backlog 0, lỗi bulk 0 và p95 đọc → gửi khoảng 1.811 ms. Giá trị có thể thay đổi theo lưu lượng.

### Giới hạn dữ liệu

- Mapping alert AI hiện thiếu `s_hosts`, `s_stage_ups`, `s_rate_per_min`, và mốc ingest của Indexer. Giao diện ghi rõ các trường thiếu, hiển thị lag và p95 của worker cho phần độ trễ.
- AI incident hiện có `last_seen` và Console nhận biết thêm thay đổi triage qua giờ SQLite. Phân trang chạy trên index sống. Phần MITRE của tác nhân dựa trên tối đa 200 alert được lấy theo trang.
- Webhook giữ mặc định tắt trên lab thật và được xác minh bằng mock. Đích webhook nhận một liên kết loopback dành cho máy lab.

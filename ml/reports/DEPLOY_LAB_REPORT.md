# Triển khai AI G trong Wazuh Docker — Nhật ký lab

## G-A · Khảo sát chỉ đọc — 09/12/2026

| Kiểm tra | Lệnh | Kết quả |
| --- | --- | --- |
| Container | `docker ps` | Manager, Indexer, Dashboard đều đang chạy image Wazuh **4.14.11**. Agent cũng báo 4.14.11. Phiên bản này khác 4.9.0 trong mô tả ban đầu. |
| Cấu hình Compose đang dùng | `docker inspect --format … soc-lab-wazuh.manager-1` | Nhãn project chỉ đến `/mnt/d/Hoc_Tap/2026-2027/KI_1/An_ninh_may_tinh/TEMP/wazuh-docker/single-node/{docker-compose.yml,compose.lab.yml}`. Cả hai tồn tại. |
| Cổng publish | `docker port` trên ba container | Indexer `127.0.0.1:9200`; Dashboard `127.0.0.1:443` → 5601; API Manager `127.0.0.1:55000`. Cổng agent 1514/1515 cũng chỉ publish trên loopback. |
| Volume và quyền đọc | `docker volume ls`, `docker volume inspect soc-lab_wazuh_logs`, `namei -l`, `test -r`, `docker exec … stat` | Volume `soc-lab_wazuh_logs` gắn tại `/var/ossec/logs` trong Manager. File ở `/var/ossec/logs/alerts/alerts.json`, quyền `0640 wazuh:wazuh`. Docker Desktop báo đường dẫn volume trong daemon là `/var/lib/docker/volumes/soc-lab_wazuh_logs/_data`. Ubuntu WSL không có `/var/lib/docker`, user `dat` không thể đọc file bằng đường dẫn host đó. Đường dẫn tương ứng kiểm tra dưới `/mnt/wsl/docker-desktop` cũng không tồn tại. |
| CA và TLS | `docker inspect` danh sách mount, `stat`, `openssl x509` | CA đọc được tại `/mnt/d/Hoc_Tap/2026-2027/KI_1/An_ninh_may_tinh/TEMP/wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/root-ca.pem`. Indexer mount file này. Cert Indexer có SAN `DNS:wazuh.indexer`; Docker network `soc-lab_default` có alias đúng tên đó. Khảo sát chỉ đọc cert cục bộ, chưa gọi Indexer. |
| Agent victim | `docker exec soc-lab-wazuh.manager-1 /var/ossec/bin/agent_control -l` và `-i 001` | `001 ubuntu22-victim-lab2` ở trạng thái `Disconnected`; agent Manager nội bộ `000` active. |
| Log trong 60 giây | `docker exec … wc -l -c /var/ossec/logs/alerts/alerts.json` và `stat` mỗi lần | Từ **19:08:22** đến **19:09:22** giờ Việt Nam: **1 → 1 dòng, 479 → 479 byte**, inode 403511 giữ nguyên. Chưa quan sát được cảnh báo mới trong cửa sổ này. |
| WSL và dung lượng | `ps -p 1 -o comm=`, `df -h "$HOME" /mnt/d` | PID 1 là `systemd`. Filesystem Linux còn 953 GiB; ổ D: còn 94 GiB. |
| Runtime và model | `python -V`, `sha256sum …/selection.json` | Runtime pin có Python 3.12.3. Hash selection khớp `946b2b1988162819f2418612408291c03674f9873feee808081dc15a76c082bd`. |
| File env | `test -f "$HOME/siem-ai/env"` | Chưa tồn tại. Không mở hoặc in giá trị thông tin xác thực. |

### Phương án trình duyệt ở cổng A

Ưu tiên **container AI riêng** chạy trên cùng Docker Desktop, mount volume `soc-lab_wazuh_logs` ở chế độ chỉ đọc, dùng pinned runtime và mount thư mục trạng thái Linux riêng. Cần xác minh quyền đọc `0640` bằng GID của volume. Container AI có thể tham gia `soc-lab_default` để dùng `https://wazuh.indexer:9200` đúng SAN, với root CA mount chỉ đọc. Có thể quản lý start/stop bằng Docker, không cần nohup bên trong container. Phương án này giữ nguyên Compose và không restart ba container Wazuh.

Nếu cần bắt buộc chạy process AI trực tiếp trong Ubuntu WSL, systemd đã sẵn sàng. Khi đó cần đưa log ra một đường dẫn WSL đọc được, chẳng hạn bind mount có backup và phương án giữ dữ liệu hiện có. Chỉ lập diff để duyệt trước khi đổi Compose. Việc đổi quyền trên đường dẫn volume hiện tại không giải quyết được vì volume nằm ở Docker Desktop daemon.

### Trạng thái

**Dừng ở cổng A, chờ người dùng duyệt phương án và tự tạo `~/siem-ai/env` quyền 0600.** Agent đang disconnected và log không tăng, nên chưa có bằng chứng về dòng alert mới để kiểm tra tiếp nối/rotation trong bài chạy khô. Chỉ tạo báo cáo này. Chưa tạo config, chưa chạy service AI, chưa sửa Compose, chưa ghi Indexer hoặc import Dashboard.

## Chuyển thư mục lab — lựa chọn 1

Người dùng chọn dựng stack mới trong `soc` và giữ volume cũ. Đã sao chép cấu hình Wazuh vào `soc/wazuh-docker/single-node`, đặt project mới `soc-local`, xác minh bằng `docker compose config --quiet` rồi chạy `docker compose up -d --pull never`. Giữ các cổng mới trên loopback để chạy song song.

| Thành phần | Cổng mới | Kiểm tra |
| --- | ---: | --- |
| Manager | 12514, 12515, 15500 | `agent_control -l` trả về Manager nội bộ 000. Victim chưa đăng ký trên project mới. |
| Indexer | 19200 | Curl trong container xác minh bằng CA và tên `wazuh.indexer`, trả HTTP 401 khi chưa gửi thông tin xác thực. |
| Dashboard | 18443 | Curl trong container xác minh bằng CA và tên `wazuh.dashboard`, trả HTTP 302. |

Đường dẫn Compose cũ và các volume `soc-lab_*` giữ nguyên. Project cũ vẫn chạy để rollback. Curl Windows qua cổng publish báo Schannel không xác định được trạng thái thu hồi chứng chỉ; chưa xác minh Dashboard qua trình duyệt Windows. Đích tiếp theo là đưa agent victim tới cổng Manager mới qua adapter host-only `192.168.56.1` sau khi duyệt thay đổi bind. Khi Manager mới thấy agent Active và nhận alert mới, có thể dừng project cũ bằng Compose `stop` để giữ volume. Chưa chạy service AI và chưa ghi vào Indexer.

### Mở cổng agent của stack mới

Sau khi người dùng đồng ý, sao lưu `soc/wazuh-docker/single-node/compose.lab.yml` thành `compose.lab.yml.before-host-only-20261209-192550`. Đổi hai publish agent sang `192.168.56.1:12514 → 1514/tcp` và `192.168.56.1:12515 → 1515/tcp`. Compose config qua kiểm tra. Lệnh `docker compose up -d --no-deps --pull never wazuh.manager` chỉ tái tạo Manager của project `soc-local`. Kết nối TCP từ Windows tới cả hai cổng thành công. API Manager vẫn dùng `127.0.0.1:15500`.

Manager mới hiện chỉ liệt kê agent nội bộ 000. VirtualBox báo `Ubuntu22_desktop Clone_lab2` đang tắt, có NIC Internal Network và NAT, chưa có NIC Host-only. Thử kết nối SSH tới `192.168.56.20` bị timeout. Chưa đổi mạng VM, đăng ký agent, xác nhận alert mới hoặc dừng stack cũ.

### Thử kết nối SSH để chuyển agent

Alias SSH hiện có là `ubuntu-vm`, trỏ tới `datnguyen@127.0.0.1:2222`. Sau khi người dùng yêu cầu tự thực hiện qua SSH, đã khởi động VM `Ubuntu22_desktop Clone_lab2` và thêm chuyển tiếp NAT lúc chạy `127.0.0.1:2222 → guest:22`. VM báo `running`, nhưng OpenSSH timeout trong lúc đợi banner, trước xác thực. Chưa có truy cập shell guest. Giữ nguyên kiểm tra host key, hai NIC hiện có và cả hai stack Wazuh.

### Khôi phục boot Ubuntu

Tạm dừng project `soc-local` bằng Compose `stop` để giảm tải host, giữ volume và để `soc-lab` tiếp tục chạy. Console Ubuntu báo kernel RCU stall và tác vụ chờ. Gửi ACPI và kiểm tra trong 60 giây, VM vẫn running. Sau khi người dùng yêu cầu xử lý tự động, buộc tắt riêng VM, đặt `accelerate3d=off` và khởi động lại bằng GUI. Đã xác nhận console lên màn hình đăng nhập người dùng `datnguyen`. Kiểm tra SSH qua cổng 2222 vẫn timeout, nên chưa sửa agent trong guest.

### Hoàn thành chuyển victim sang Manager mới

Người dùng bật SSH và thêm rule UFW giới hạn nguồn NAT `10.0.3.2` tới `10.0.3.15:22`. Đối chiếu fingerprint ED25519 từ console trước khi tin host key; tạo khóa SSH lab sau khi người dùng đồng ý. Hai cổng 12514/12515 đều truy cập được từ Ubuntu. Script `ml/deploy/lab/migrate_agent_soc_local.sh` sao lưu cấu hình và khóa agent trước khi thay đổi. Lần đầu `agent-auth` từ chối chứng chỉ khi dùng IP và đã rollback. Lần sau dùng tên chứng chỉ `wazuh.manager` qua ánh xạ chỉ tồn tại trong namespace của tiến trình đăng ký, giữ xác minh TLS.

Sau `AGENT_MIGRATION_DONE`, `agent_control -l` xác nhận victim `001 ubuntu22-victim-lab2` **Active**. Duyệt JSONL trong Manager mới xác nhận **3 alert của victim trong 191 alert**. Đã dừng project cũ `soc-lab` bằng Compose `stop`; ba container chuyển sang Exited và danh sách 15 volume cũ vẫn còn. Để rollback, cần khôi phục cấu hình/khóa agent từ bản sao lưu phù hợp và dùng `docker compose … -p soc-lab start` với hai tệp Compose cũ.

### G-B · Chuẩn bị AI trên Docker

`~/siem-ai/env` đã tồn tại, quyền 0600. Không đọc giá trị credential vào log. Sao chép bundle vào `~/siem-ai/artifacts`, kiểm SHA của selection, model và scale thành công. Dùng Docker thay vì nohup vì cần đọc volume do Docker Desktop sở hữu. Image AI lấy Python 3.12.3 base theo digest, dùng lại package từ runtime pin ở WSL và kiểm tra import/phiên bản trong image. Lần build đầu dừng ở tải wheel chậm, sau đó build từ package có sẵn thành công.

Container `soc-local-ai-preview` chạy user WSL, dùng supplementary GID 999 để đọc log 0640. Mount `soc-local_wazuh_logs` chỉ đọc, bind source và model chỉ đọc, state/outbox và preview đặt trong `~/siem-ai` trên filesystem Linux. Dry run đặt `--network none`, dùng FileSink và không đưa file env vào container. Tệp triển khai mới nằm trong `ml/deploy/lab/`.

Từ root repo trong WSL, vào `bash ml/deploy/lab/run_service.sh start`, `status` hoặc `stop`. Lệnh stop giữ volume Manager và trạng thái AI để kiểm tra checkpoint. Dùng `verify_preview.py ~/siem-ai` với runtime pin để kiểm tra số JSONL, ID trùng, checkpoint, outbox và health.

### G-C · FileSink — hoàn tất, dừng ở cổng C

Lượt đầu chạy từ **19:59:11** đến sau mốc **20:04:11** giờ Việt Nam. Sau đó `run_service.sh stop` rồi `start`; Docker ghi thời điểm restart **20:04:14** và container tiếp tục chạy `exit=0`.

| Chỉ số | Trước restart | Sau restart |
| --- | ---: | ---: |
| Alert JSONL duy nhất | 403 | 406 |
| Incident JSONL duy nhất | 7 | 7 |
| Lô checkpoint | 10 | 11 |
| Inode / offset | 404811 / 933.933 | 404811 / 936.734 |
| Kích thước checkpoint | 3.132 byte | 8.669 byte |
| Outbox pending / dead-letter | 0 / 0 | 0 / 0 |
| Latency read→outbox p50 / p95 / p99 | 27,21 / 40,50 / 42,26 ms | 27,16 / 40,48 / 42,26 ms |
| RSS đỉnh do service báo | 133,73 MiB | 135,42 MiB |
| Alert/s trong cửa sổ health cuối | 0,00 | 0,10 |
| Lag sự kiện tại thời điểm lấy health | 156,34 s | 24,37 s |

Kiểm tra JSONL không thấy trùng ID. Cùng inode và offset tăng sau restart, số alert tăng đúng ba với các incident hiện có được cập nhật. Lag là tuổi của sự kiện mới nhất so với clock service, tách khỏi latency xử lý. Các số alert/s ở đây là lưu lượng lab trong cửa sổ health, không phải benchmark tải tối đa.

**Chờ duyệt G-D.** Preview vẫn chạy bằng FileSink, không kết nối mạng. Chưa PUT template, chưa import Dashboard, chưa dùng thông tin xác thực để ghi Indexer.

## H-1 · Khảo sát nội dung phát hiện trên Wazuh 4.14.11

**Cổng H-1 — chờ duyệt.** Mọi lệnh dưới đây chỉ đọc hoặc dùng `wazuh-logtest` với log tổng hợp qua stdin. Chưa sửa Manager, agent, Suricata hoặc Compose. Chưa chạy G-D.

### Manager và rule

| Kiểm tra | Bằng chứng |
| --- | --- |
| SHA-256 repo | `8f68534780f7b14a4071d446e3df7bc1888a347924219c7063fa653ba5727fcf` |
| SHA-256 trong Manager | `991dc926bd2e3aec88bd79be1c8b458777f64f489b3e6524e682ac33620425f4` |
| Rule cục bộ hiện diện | Chỉ rule mẫu `100001` level 5, SSHD. Trùng số với rule `100001` trong repo nhưng là định nghĩa khác. Chưa mount file rule repo. |
| Rule trong repo | `100001–100004`, `100101–100103`, `100110–100111`, `100201–100207`, `100210–100211`. Tổng 18, cú pháp XML đọc được khi bọc các group trong root tạm. |
| Decoder | Manager chỉ có `local_decoder_example`. Không tìm thấy decoder tùy chỉnh đi kèm trong repo. Decoder dựng sẵn `json` và `sshd` hoạt động với ba fixture. Các trường audit tương quan cần kiểm chứng riêng ở H-2. |
| Kiểm cấu hình hiện tại | `wazuh-analysisd -t` exit 0, áp dụng cấu hình đang chạy. |

Lệnh kiểm tra gồm `sha256sum`, `grep` trong `/var/ossec/etc/rules`, `/var/ossec/ruleset/rules`, `cat .../local_decoder.xml`, `docker inspect` chỉ lấy mount type/destination, `wazuh-analysisd -t` và `wazuh-logtest -l <location>`. Lượt gửi stdin đầu tiên bị thêm BOM, nên đã chạy lại bằng ASCII/base64 không BOM. Chỉ dùng kết quả lượt sau.

| Log tổng hợp | Decoder | Rule cuối | Level | Điều được xác nhận |
| --- | --- | ---: | ---: | --- |
| Một record EVE alert | json | 86601 | 3 | Decoder thấy `alert.signature`, `alert.signature_id`, `src_ip`, `dest_ip` trực tiếp trong logtest. Không dùng tiền tố `data.` khi khớp những trường đó ở rule. |
| Một record SSH failed | sshd | 5710 | 5 | Decoder thấy `srcip` và user. |
| Một record SSH accepted | sshd | 5715 | 3 | Decoder thấy `srcip`, `srcport`, `dstuser`. |

Trong ruleset cài sẵn có các rule cha `5712`, `5720`, `5763` của `100110`. `same_source_ip` trong `100111` là bí danh cũ của `same_srcip`; rule có `if_matched_sid` và `timeframe` nhưng thiếu `frequency` tường minh. `100204` tương quan SID `100103` (EVE) bằng `audit.ppid`, trường không xuất hiện trong EVE mẫu. `100210` và `100211` tham chiếu `100106` không có trong file repo hoặc ruleset tìm được, đồng thời dùng hai `if_matched_sid` mỗi rule. `100208` và `100209` thiếu định nghĩa. Đây là phát hiện rà soát, chưa coi các custom rule đã được load hoặc đạt match. [Wazuh Rules Syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)

### Victim và Suricata

- Agent `001 ubuntu22-victim-lab2` Active. SSH xác nhận `wazuh-agent` và `suricata` đều active. `suricata` chạy dùng `/etc/suricata/suricata.yaml`. YAML khai báo `/etc/suricata/rules/{suricata.rules,lab-scan.rules}`. Log lần khởi động hiện tại ghi **2 file, 53.532 rule nạp thành công, 0 lỗi**. Trong `lab-scan.rules` có SID `1000002`; file `local.rules` của repo không hiện diện ở đường dẫn cấu hình và không được YAML liệt kê.
- Sau 30 giây, EVE tăng **1.448 → 1.452 dòng** và **6.998.610 → 7.020.022 byte**. File tăng xác nhận Suricata đang ghi EVE; chưa chứng minh Wazuh agent đang thu EVE.
- Lúc **20:14:24 giờ Việt Nam**, đọc `alerts.json` trên Manager và lọc timestamp trong 30 phút (chuẩn hóa múi giờ `+0000` thành `+00:00`) cho **230 alert của agent 001**. Đếm theo group: `sca=209`, `syslog=20`, `pam=13`, `authentication_success=12`, `sshd=6`, `sudo=1`, `ossec=1`. Một alert có thể thuộc nhiều group. Không có group `suricata`. Location của 230 alert là SCA 209, journald 20 và wazuh-agent 1.
- Kiểm tra chỉ đọc ở V-1 sau đó xác nhận `/var/ossec/etc/ossec.conf` đã khai báo thu `/var/log/suricata/eve.json` với định dạng `json`. Kết quả này xác nhận cấu hình nguồn EVE trên agent. Snapshot Manager ở trên chưa có alert Suricata để xác nhận luồng đầu cuối.

### Diff đề xuất, chưa áp dụng

Thêm volume con chỉ đọc cho riêng Manager `soc-local` trong `soc/wazuh-docker/single-node/compose.lab.yml`. Dùng đúng đích `local_rules.xml` để thay rule mẫu 100001, tránh nạp trùng ID từ hai file.

```diff
 services:
   wazuh.manager:
     restart: unless-stopped
     mem_limit: 2g
+    volumes:
+      - ../../soc-detection-lab/wazuh/rules/local_rules.xml:/var/ossec/etc/rules/local_rules.xml:ro
     ports: !override
```

Sau khi duyệt, trước khi khởi động lại Manager, kiểm tra ruleset ứng viên trên cùng image 4.14.11 trong môi trường kiểm tra tách khỏi stack. Nếu lỗi validate, dừng và báo rule/ID cụ thể. Không tự đổi logic correlation. Backup và rollback, chạy tại `wazuh-docker/single-node` trong WSL:

```bash
cp -p compose.lab.yml compose.lab.yml.before-h2
docker cp soc-local-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml ./local_rules.xml.before-h2
# Sau khi áp dụng diff đã duyệt và kiểm tra candidate:
docker compose -p soc-local -f docker-compose.yml -f compose.lab.yml config --quiet
docker compose -p soc-local -f docker-compose.yml -f compose.lab.yml up -d --no-deps wazuh.manager
# Rollback:
cp -p compose.lab.yml.before-h2 compose.lab.yml
docker compose -p soc-local -f docker-compose.yml -f compose.lab.yml up -d --no-deps wazuh.manager
```

## V-1 · Victim qua SSH — kiểm tra xong, chờ duyệt H-2b

Giai đoạn này chỉ khảo sát victim. H-2a đã được người dùng duyệt nhưng chưa thực thi vì phải dừng tại V-1 theo thứ tự cổng. Chưa thay đổi Manager, agent, Suricata, auditd hay Indexer trong lượt V-1.

| Hạng mục | Hiện trạng xác minh |
| --- | --- |
| Agent / Suricata | `systemctl is-active` trả `active` cho cả hai. `ss -nt` thấy kết nối TCP **ESTAB** từ `10.0.3.15` đến **`192.168.56.1:12514`**. Kiểm tra bằng `sudo` xác nhận cấu hình agent cũng trỏ đúng địa chỉ, cổng và giao thức TCP. |
| Cấu hình `localfile` trên victim | `/var/ossec/etc/ossec.conf` có một stanza `/var/log/suricata/eve.json` với `log_format=json`, khớp `wazuh/ossec.conf.snippet`. |
| Interface và VirtualBox | Cấu hình `af-packet` nghe `enp0s3`, IP **172.31.250.20/24**. Victim và Kali đều gắn mạng Internal Network **lab5-dhcp**; Kali đang tắt. `enp0s8` là NAT, IP 10.0.3.15. Không có NIC Host-only trên victim. Mạng 192.168.56.1 đang dùng cho đường agent → Manager qua NAT. |
| EVE | 20:19:16 → 20:20:16 giờ Việt Nam, **1.499 → 1.506 dòng**, **7.266.736 → 7.304.214 byte**. Lúc đo 30 phút gần nhất có 224 `stats`, 2 `flow`, 0 `alert`. Alert EVE gần nhất trong file là ngày 02/12 theo timestamp file. |
| Rule Suricata | `rule-files: [suricata.rules, lab-scan.rules]`, `default-rule-path: /etc/suricata/rules`. Log khởi động ghi **53.532 rule nạp, 0 lỗi**. `lab-scan.rules` có SID 1000002, SHA-256 `ef1b4d3c999012ac70a013132afaf19cb267d27d6eb8a7ce034b71a6e98a1ea3`. Không thấy `/etc/suricata/rules/local.rules`. File repo có SHA-256 `594aa36d3afaca619868e76ae37c399c8eab2e1b9aa93c730e5ae3a952bc51db` và có cả SID 1000002. |
| Nguồn audit | `auditd` inactive, `dpkg-query` không có bản cài auditd, không thấy `/var/log/audit`. Kiểm tra có `sudo` trả `AUDITCTL_MISSING` và danh sách `localfile` cho `/var/log/audit/audit.log` rỗng. Chưa có nguồn audit trực tiếp cho `crontab_modification`, `shell_execution`, `tmp_file_deleted`. |

SSH chỉ đọc dùng `ip -br -4 addr`, `ss -nt`, `systemctl is-active`, `grep` YAML/log, `sha256sum`, đếm EVE bằng JSON parser và đọc inventory NIC VirtualBox. Không phát sinh traffic kiểm thử.

Kiểm tra có quyền đọc cấu hình dùng `ssh -tt ubuntu-vm 'sudo bash ~/.siem-ai/v1-audit.sh'` qua helper PowerShell. Output có `V1_READONLY_DONE` và SSH trả mã 0. Dòng `Connection to 127.0.0.1 closed` là thông báo kết thúc phiên qua cổng SSH chuyển tiếp của VirtualBox.

Lệnh `suricata -T -c /etc/suricata/suricata.yaml -l <thư mục tạm>` báo nạp **53.532 rule, 0 lỗi** và tiếp tục xử lý signatures. Wrapper timeout trả mã 124; tiến trình test vẫn chạy sau tín hiệu TERM, nên đã xác minh command line của PID test và dừng riêng PID đó. Chưa có exit 0 để kết luận full config test đạt. Đã xác minh daemon Suricata và Wazuh agent vẫn active sau kiểm tra.

### Diff đề xuất, chưa áp dụng

1. **Suricata.** Chép nguyên byte `suricata/local.rules` từ repo và thay tham chiếu `lab-scan.rules` trong YAML. Giữ file cũ trên đĩa để rollback. Hai file đều có SID 1000002 nên tránh nạp đồng thời.

```diff
 rule-files:
   - suricata.rules
-  - lab-scan.rules
+  - local.rules
```

Đề xuất giữ `enp0s3` vì nó nối cùng Internal Network với Kali trong lab thực tế. Nếu bắt buộc dùng Host-only `192.168.56.x`, cần duyệt một thay đổi topology riêng và xác nhận địa chỉ hai VM trước khi đổi interface Suricata.

2. **Auditd.** Dùng phạm vi mới trong mục H-2b bên dưới theo nội dung người dùng duyệt tại Cổng V-1.

**Backup và rollback.** Sau khi duyệt, dùng `sudo install -d -m 0700 /var/backups/siem-lab-<timestamp>`, sao lưu bằng `sudo cp -a --parents` cho ossec.conf, suricata.yaml và file audit/rule nếu đã tồn tại. Ghi nhận tệp mới trước khi tạo. Test YAML/rule bằng `suricata -T`, test logcollector trước khi restart. Nếu lỗi, khôi phục file có sẵn từ backup, gỡ khỏi cấu hình các tệp mới được thêm trong H-2b và restart riêng service liên quan. Không sửa nội dung logic Wazuh hoặc Suricata ở V-1.

**Cổng V-1.** Người dùng đã duyệt H-2b phương án 2 với phạm vi audit ở dưới và yêu cầu duyệt riêng trước khi đổi mạng. H-2a cũng đã được duyệt. Cả hai bước đang chờ qua cổng topology.

### Cổng duyệt topology Host-only · đề xuất chưa áp dụng

| Thành phần | Hiện trạng đọc được | Thay đổi đề xuất |
| --- | --- | --- |
| Windows / VirtualBox | `VirtualBox Host-Only Ethernet Adapter` có `192.168.56.1/24`. DHCP trên adapter này cấp `.101–.254`. `.20` và `.30` nằm ngoài dải cấp phát. | Dùng adapter hiện có. Kiểm tra trùng IP trên mạng Host-only trước khi gán IP tĩnh. |
| Victim `Ubuntu22_desktop Clone_lab2` | Đang chạy. NIC 1 là Internal Network `lab5-dhcp`, NIC 2 là NAT, NIC 3 đang tắt. SSH dùng NAT forward `127.0.0.1:2222 → 10.0.3.15:22`. | Tắt mềm một lần để thêm NIC 3. Cấu hình IP tĩnh `192.168.56.20/24` trên thiết bị `labhost0` nhận diện theo MAC. |
| Kali `kali-linux-2026.1-virtualbox-amd64` | Đang tắt. NIC 2 là Internal Network `lab5-dhcp`, NIC 3 đang tắt. Chưa kiểm tra cấu hình mạng trong guest. | Thêm NIC 3, cấu hình `192.168.56.30/24` trên NIC mới qua console. Dùng profile NetworkManager nếu guest đang dùng NetworkManager. |
| Đường agent → Manager | `ip -4 route get 192.168.56.1` trả `via 10.0.3.2 dev enp0s8 src 10.0.3.15`. `ss` ghi nhận TCP established đúng tuyến NAT. Profile NetworkManager `Wired connection 1` đang dùng DHCP và chưa có route tĩnh IPv4. | Thêm route `/32` tới `192.168.56.1` qua `10.0.3.2` trên profile NAT trước khi gán `.20/24`. Route kết nối `/24` của NIC mới sẽ ưu tiên hơn default route NAT nếu thiếu route `/32`. |

**VirtualBox** dùng `VBoxManage` 7.2.20, đã xác minh tên tùy chọn qua `modifyvm --help`.

```diff
 Ubuntu22_desktop Clone_lab2 (NIC 3)
-nic3=none
+nic3=hostonly type=82540EM cable=on adapter="VirtualBox Host-Only Ethernet Adapter" mac=080027560020
 kali-linux-2026.1-virtualbox-amd64 (NIC 3)
-nic3=none
+nic3=hostonly type=82540EM cable=on adapter="VirtualBox Host-Only Ethernet Adapter" mac=080027560030
```

**Netplan trên victim** thêm file `/etc/netplan/90-siem-lab-hostonly.yaml` mode `0600`. Renderer hiện tại là NetworkManager. Xác nhận MAC và tên `labhost0` sau khi áp dụng. Kali dùng một profile riêng gắn MAC `08:00:27:56:00:30`, phương thức IPv4 manual với `192.168.56.30/24` và `ipv4.never-default=yes`. Cả hai cấu hình IP tĩnh đều không khai báo gateway hoặc DNS. [Tài liệu cấu hình Netplan 0.107](https://netplan.readthedocs.io/en/0.107/netplan-yaml/)

```diff
--- /dev/null
+++ /etc/netplan/90-siem-lab-hostonly.yaml
+network:
+  version: 2
+  renderer: NetworkManager
+  ethernets:
+    labhost0:
+      match:
+        macaddress: '08:00:27:56:00:20'
+      set-name: labhost0
+      dhcp4: false
+      dhcp6: false
+      accept-ra: false
+      link-local: []
+      addresses: [192.168.56.20/24]
```

```diff
 NetworkManager · Wired connection 1 (victim, enp0s8)
-ipv4.routes: --
+ipv4.routes: 192.168.56.1/32 via 10.0.3.2
```

Route được thêm vào profile đang phục vụ `enp0s8` theo UUID `b6461661-bd03-3374-8c18-debc4595da77`, dùng `nmcli connection modify uuid … +ipv4.routes '192.168.56.1/32 10.0.3.2'` rồi `nmcli device reapply enp0s8`. Kiểm tra lại `ip -4 route get 192.168.56.1`, phiên SSH mới và kết nối agent sau khi NIC Host-only lên. Cấu hình agent vẫn dùng `192.168.56.1:12514/tcp`.

**Suricata** đổi interface bắt gói và mục rule-files. `HOME_NET` hiện là `[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]`, đã bao phủ toàn bộ `192.168.56.0/24`. Lệnh khởi động của service dùng `--af-packet` theo YAML.

```diff
 af-packet:
-  - interface: enp0s3
+  - interface: labhost0
@@
 rule-files:
   - suricata.rules
-  - lab-scan.rules
+  - local.rules
```

Chép nguyên file `suricata/local.rules` của repo để đối chiếu SHA-256 và lưu `lab-scan.rules` tại chỗ. Chạy `suricata -T` với timeout 15 phút và log riêng. Exit 0 là điều kiện restart. Sau restart kiểm tra dịch vụ, interface đang capture, EVE và kết nối agent. Dùng ICMP thông thường để kiểm tra luồng Kali → victim.

**Backup trước khi áp dụng.** Lưu trạng thái `showvminfo --machinereadable` và bản sao hai file `.vbox` khi các VM đã tắt vào `soc/wazuh-docker/single-node/backups/hostonly-<timestamp>/`. Trên victim, sao lưu `/etc/netplan`, `suricata.yaml`, các file rule có sẵn và các giá trị cần khôi phục của profile NAT vào `/var/backups/siem-lab-<timestamp>/` quyền `0700`. Khi áp dụng phần audit, sao lưu thêm `ossec.conf` và file audit rules nếu có. Trên Kali, lưu danh sách profile trước khi thêm profile mới. Các backup cấu hình mạng chứa dữ liệu vận hành và được lưu cục bộ.

**Rollback.** Trên victim, phục hồi YAML Suricata và xác minh cấu hình trước khi restart, xóa file Netplan mới rồi áp dụng từ console. Sau khi route Host-only đã biến mất, gỡ đúng route `/32` mới khỏi profile NAT bằng `-ipv4.routes` và kiểm tra lại agent qua NAT. Trên Kali, xóa profile mới. Tắt mềm cả hai VM, phục hồi NIC 3 về `none` và các thuộc tính NIC 3 theo bản sao cấu hình. Đưa victim về trạng thái chạy và Kali về trạng thái tắt như lúc bắt đầu. Kiểm tra lại SSH forward và agent Active.

### H-2b · Phạm vi audit và sửa rule đã duyệt, chưa áp dụng

Tạo `/etc/audit/rules.d/70-siem-lab.rules` và thêm stanza audit cho agent sau khi qua cổng topology.

```text
-w /etc/crontab -p wa -k crontab_modification
-w /etc/cron.d -p wa -k crontab_modification
-w /var/spool/cron/crontabs -p wa -k crontab_modification
-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/bash -k shell_execution
-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/dash -k shell_execution
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F dir=/tmp -k tmp_file_deleted
```

```xml
<localfile>
  <log_format>audit</log_format>
  <location>/var/log/audit/audit.log</location>
</localfile>
```

Dùng `wazuh-logtest` 4.14.11 để ghi các trường decoder thực tế `audit.key`, `audit.exe`, `audit.terminal`, `audit.ppid`, `audit.name` theo từng mẫu. Diff Wazuh đã duyệt chỉ áp dụng trong rule `100204` của `wazuh/rules/local_rules.xml`.

```diff
   <rule id="100204" level="15" timeframe="120" frequency="2">
-    <if_matched_sid>100103</if_matched_sid>
+    <if_matched_sid>100203</if_matched_sid>
     <same_field>audit.ppid</same_field>
```

**Quyết định cuối.** Người dùng duyệt toàn bộ các pha và bỏ các cổng trung gian. Thay đổi duy nhất so với đề xuất topology là để agent đi trực tiếp qua Host-only tới `192.168.56.1:12514`. Không tạo route `192.168.56.1/32` qua NAT.

## H-2b · Topology và thu log

- Gửi ACPI để tắt mềm victim, rồi sao lưu hai file `.vbox` và trạng thái máy ở `soc/wazuh-docker/single-node/backups/hostonly-20261209-203711/`. Gắn NIC 3 Host-only cho cả hai VM, xác minh lại MAC và NAT forward sau khi gắn. Cả hai VM đã khởi động. Victim nhận DHCP `192.168.56.104/24`, Kali nhận DHCP `192.168.56.105/24`. Các IP tĩnh được duyệt là `.20` và `.30`.
- Trên victim, `ip -4 route get 192.168.56.1` trả `dev enp0s9 src 192.168.56.104`. `ss -nt state established` xác nhận `192.168.56.104:52909 → 192.168.56.1:12514`. Manager thấy agent 001 Active. SSH quản trị vẫn qua NAT `10.0.3.15:22`.
- Đã chép cấu hình Netplan, audit và rule Suricata qua SCP vào `~/.siem-ai/`, xác minh cú pháp Bash của script áp dụng và SHA-256 của `local.rules`. Việc chép chỉ chuẩn bị file. Helper PowerShell `%TEMP%\siem-h2b-victim.ps1` gọi script một lần qua `sudo`, ghi kết quả theo từng phần vào `%TEMP%\siem-h2b-victim-result.txt`. Tại lần kiểm tra gần nhất, `sudo -n` cần mật khẩu, `auditd` inactive, Suricata và agent active.
- Kali đã lên màn hình đăng nhập. Profile NetworkManager theo MAC `08:00:27:56:00:30` và phép ping SID 1000001 chờ hoàn tất cấu hình trong guest.
- Rollback phần VirtualBox dùng cấu hình đã backup. Script victim sao lưu cấu hình vào `/var/backups/siem-lab-<timestamp>/` và có rollback riêng cho Netplan, audit và Suricata. Bước Suricata yêu cầu `suricata -T` exit 0 trước khi restart.

## H-2a · Nạp rule trên Manager

- Sửa duy nhất tham chiếu của Wazuh rule 100204 từ `100103` sang `100203` theo diff đã duyệt. Bản repo trước sửa lưu ở `soc/wazuh-docker/single-node/backups/h2-rules-20261209-203649/local_rules.repo.before.xml`.
- Backup Compose override và rule mặc định ở `soc/wazuh-docker/single-node/backups/h2a-20261209-133840/`. Thêm bind mount `../../soc-detection-lab/wazuh/rules/local_rules.xml:/var/ossec/etc/rules/local_rules.xml:ro`. Kiểm `docker compose config --quiet` và chỉ recreate `wazuh.manager` với `up -d --no-deps --pull never`.
- 20:38:42 giờ Việt Nam bắt đầu recreate. SHA-256 đọc từ Manager và repo cùng là `b42b80aa6e6ac095a5bae0b916241bbe6f7b71092f7af18de8842b507cb6de25`. `wazuh-analysisd -t` exit 0 lúc 20:38:56. Lần truy vấn agent ngay sau đó gặp Wazuh DB đang khởi động. Keepalive ghi nhận sau đó là 20:39:18 và agent Active. VM đã tắt mềm trong cùng đợt, nên chênh giữa các keepalive 20:36:14 và 20:39:18 là khoảng gián đoạn gộp 3 phút 04 giây, chưa tách riêng thời gian do recreate Manager.
- Rollback Manager chép lại backup `compose.lab.yml` rồi chạy lại lệnh Compose chỉ cho Manager.

## H-2c · Logtest Wazuh 4.14.11

Chạy `bash ml/deploy/lab/check_rules.sh`. Mỗi fixture là văn bản tổng hợp được đưa vào stdin của `wazuh-logtest`. Rule tương quan nhận cả chuỗi mẫu trong cùng một phiên. Kết quả **13/18** khớp ID và level, trong đó **11/16** rule của bảng README khớp.

| Rule | Level mong đợi | ID/level quan sát | Kết quả |
| --- | ---: | --- | --- |
| 100101 | 7 | 100101/7 | Đạt |
| 100102 | 10 | 100102/10 | Đạt |
| 100103 | 12 | 100103/12 | Đạt |
| 100110 | 12 | 5710/5, 100110/12 | Đạt |
| 100111 | 14 | 5710/5, 100110/12, 100111/14 | Đạt |
| 100001 | 12 | 100001/12 | Đạt |
| 100002 | 12 | 100002/12 | Đạt |
| 100201 | 12 | 100201/12 | Đạt |
| 100202 | 7 | 100202/7 | Đạt |
| 100203 | 12 | 80700/0 | Decoder xuất `audit.tty`; rule dùng `audit.terminal`. |
| 100204 | 15 | 80700/0 | Cần rule 100203 khớp để có lịch sử tương quan. |
| 100205 | 8 | 80700/0 | Decoder xuất `audit.file.name`; rule dùng `audit.name`. |
| 100206 | 14 | 100206/14 | Đạt |
| 100207 | 13 | 100207/13 | Đạt |
| 100210 | 15 | 100206/14, 80700/0, 100103/12 | Tham chiếu 100106 thiếu trong ruleset repo, chuỗi hiện tại không khớp. |
| 100211 | 15 | 100206/14, 100201/12, 100102/10 | Tham chiếu 100106 thiếu trong ruleset repo, chuỗi hiện tại không khớp. |
| 100003 | 10 | 100003/10 | Đạt |
| 100004 | 13 | 100004/13 | Đạt |

Các field audit có thật trong logtest gồm `audit.key`, `audit.exe`, `audit.ppid`, `audit.tty` và `audit.file.name` với record PATH. Decoder xuất `audit.command` cho comm. Các rule ngoài thay đổi đã duyệt của 100204 vẫn giữ logic hiện tại.

## G-D · Indexer và Dashboard

- Đã chuẩn bị `compose.ai.yml` với `restart: unless-stopped`, mạng `soc-local_default`, volume log chỉ đọc, CA lab và state riêng `~/siem-ai/state-indexer`. Compose qua `config --quiet`; bước đó chỉ xác minh cú pháp và nội suy biến.
- File `~/siem-ai/env` có mode `0600`. Lúc kiểm tra thiếu `WAZUH_INDEXER_USER` và `WAZUH_INDEXER_PASSWORD`, nên chưa có xác thực để tạo writer, dùng admin dự phòng, cài template, import Dashboard hoặc khởi động service. Admin dự phòng có quyền rộng hơn các index AI nếu được dùng. Preview vẫn chạy để giữ luồng FileSink.
- Trong mạng Docker, kiểm TLS và hostname bằng CA lab thành công trên cả Dashboard (HTTP 302) và Indexer (HTTP 401 khi chưa gửi xác thực). Windows nhận kết nối TCP cổng 18443. Dashboard có SAN `DNS:wazuh.dashboard`. Mở bằng `https://wazuh.dashboard:18443` với tên phân giải về Windows loopback. Saved search dự kiến sau import là **Hàng đợi ưu tiên AI**.

## H-3 · Phép đo đầu cuối

Trên chính victim, thực hiện 6 lần xác thực SSH sai có kiểm soát tới `127.0.0.1` bằng một tên thử nghiệm đã xác nhận không tồn tại. Cả 6 lần bị từ chối. Phiên thử chạy 20:44:17.854–20:44:38.315 giờ Việt Nam.

| Mốc | Giờ Việt Nam | Kết quả |
| --- | --- | --- |
| Bắt đầu sự kiện thử | 20:44:17.854 | SSH localhost |
| Alert đầu ở Manager `alerts.json` | 20:44:20.132 | 5710 level 5, ID `1796823860.1594551`, sau 2,278 giây |
| Alert tương quan ở Manager | 20:44:28.130 | 100110 level 12, ID `1796823868.1600509`, sau 10,276 giây |
| Tổng cảnh báo khớp tên thử trên agent 001 | 20:44:20.132–20:44:38.145 | 11 alert 5710 và 1 alert 100110 |
| G chấm alert đầu qua FileSink | 20:44:20.796 | Sau timestamp Wazuh 664,20 ms. Ledger xác nhận cập nhật incident sau 2,945 giây tính từ lúc bắt đầu thử. |
| G chấm alert 100110 qua FileSink | 20:44:28.788 | Sau timestamp Wazuh 658,69 ms. Ledger xác nhận cập nhật cùng incident sau 10,939 giây tính từ lúc bắt đầu thử. |
| Indexer gốc → alert AI → incident | — | Chưa đo, đang thiếu xác thực Indexer và AI sink chưa chạy |

Cả 12/12 alert SSH khớp ID trong FileSink. Snapshot preview có 530 alert và 17 incident với 0 ID trùng. Thời điểm ledger xác nhận FileSink và chu kỳ xuất JSONL là hai mốc riêng.

## H-4 · Vận hành và holdout

- Đã thêm `soc_up.sh`, `soc_down.sh`, `soc_status.sh`; `soc_down.sh` dùng `stop`. Kiểm Bash, Python và Compose qua kiểm tra cú pháp. `soc_status.sh` báo Manager, Indexer, Dashboard và agent 001 OK. Hai mục AI và số lượng tài liệu AI chưa đạt.
- Test service G4 **10/10**, gồm rotation, truncation, crash recovery và dedup qua restart. Test service G7 **8/8** với cả `ml/src` và `ml/tests_v2` trong `PYTHONPATH`, gồm replay lỗi bulk, rotation và checkpoint. Đây là kết quả test, tách biệt phép đo restart trên Indexer thật. Docker Desktop còn chạy PostgreSQL của project khác, nên phép restart toàn Docker Desktop chưa thực hiện.
- Cập nhật README, sơ đồ kiến trúc, `LAB_HOLDOUT_CHECKLIST.md` và `holdout_eval.py`. Evaluator truy vấn cửa sổ UTC bằng TLS, đối chiếu alert giữa AI và Wazuh, xếp hạng A/G rồi gọi `ait_behavior_metrics.Evaluation`. Mẫu tổng hợp kiểm được thứ tự A/G và Workload@80%. Giữ ground truth holdout độc lập với lần kiểm tra ping hoặc SSH.

### Checklist kết quả

| Điều kiện | Trạng thái |
| --- | --- |
| Agent 001 Active qua Host-only và Kali ping `192.168.56.20` | Agent đạt qua IP DHCP `.104`. IP tĩnh và ping còn chờ. |
| SHA rule Manager = repo, kiểm tất cả rule README | SHA đạt. 11/16 rule README đạt, 5 lỗi có lý do ở bảng logtest. |
| `suricata -T` exit 0, capture `labhost0`, ping → SID 1000001 → rule 100101 trong Indexer | 100101 đạt trong logtest. Luồng live và test cấu hình còn chờ. |
| Auditd active và `sh -c true` không TTY → 100203 | Chưa đạt. Cài đặt cần sudo, logtest xác nhận lệch field terminal. |
| AI Indexer sink, count tăng, restart không trùng | Đạt. Từ 0 lên 537 alert và 17 incident. Restart không trùng ID và không mất tài liệu. |
| Dashboard import và trễ tới incident | Đạt. Import đủ 8 mục. Truy vấn thấy incident của sự kiện mới sau 8,586 giây tính từ lúc bắt đầu thử. |
| `soc_status.sh` tất cả xanh | 6/6 kiểm tra đạt sau restart AI. |

### Chưa xong

- Cần xác thực sudo trên victim để áp Netplan, auditd và Suricata, và đăng nhập Kali để áp profile IP tĩnh.
- Cần dữ liệu holdout và ground truth để đánh giá chính thức. Đã kiểm bộ đọc bằng cửa sổ SSH smoke.
- 100203, 100204, 100205, 100210 và 100211 chưa kích hoạt đúng level trên logtest. Đã ghi nguyên nhân và phạm vi thay đổi rule được cấp quyền.

### Kiểm tra lại từ Windows

- Manager, Indexer, Dashboard và agent 001 vẫn đạt 4/6 kiểm tra của `soc_status.sh`. SHA rule vẫn khớp repo và `wazuh-analysisd -t` exit 0. Agent kết nối Host-only từ `192.168.56.104` tới `192.168.56.1:12514`. Suricata vẫn nghe `enp0s3`, auditd inactive và `sudo -n` cần người dùng xác thực.
- AI FileSink đang chạy. Tại thời điểm kiểm tra có 537 alert và 17 incident, 0 ID trùng. Hai biến xác thực Indexer vẫn thiếu trong env của WSL.
- Kết nối từ Windows tới `127.0.0.1:18443` với SNI `wazuh.dashboard` và CA lab qua Python 3.11 xác minh TLS 1.3 và nhận HTTP 302 tới `/app/login`. Trước khi cấu hình trình duyệt, Schannel báo không xác định được trạng thái thu hồi với phép thử curl và Python 3.14 mặc định strict báo CA thiếu extension key usage. Người dùng sau đó thêm hostname và tin cậy CA trên Windows.
- Người dùng đã mở Threat Hunting → Events trong trình duyệt. Ảnh chụp với bộ lọc `agent.id: "001" and rule.id: "100110"` và Last 24 hours hiển thị đúng một kết quả, level 12, lúc 20:44:28.130 ngày 09/12/2026 giờ Việt Nam. Đây là bằng chứng alert native đã xuất hiện trên Dashboard. Thời điểm Indexer tiếp nhận alert và luồng AI Indexer vẫn chưa được đo.

### G-D · AI Indexer đã hoạt động

- Xác thực admin từ `~/siem-ai/env` bằng HTTPS trong mạng Docker với CA lab. Trước khi cài, cả hai index AI có 0 tài liệu. Đọc trạng thái tài nguyên trước khi tạo, lưu ở `~/siem-ai/gd-20261209-140918-Ix8N/security-before.json`. Tạo role `siem_ai_writer`, user `siem-ai-writer` và mapping chuyên dụng. Role có bulk ở cluster, index và create chỉ trên `wazuh-ai-alerts-*` và `wazuh-ai-incidents`. Kiểm user writer đăng nhập được và đọc `wazuh-alerts-*` bị từ chối HTTP 403. Thông tin writer nằm trong `~/siem-ai/env` quyền `0600`. [OpenSearch Security APIs](https://docs.opensearch.org/latest/security/api/) [Quyền bulk](https://docs.opensearch.org/latest/security/access-control/permissions/)
- Backup trạng thái template và saved objects vào `~/siem-ai/gd-assets-20261209-140953-sZSt/assets-before.json`. Cài và đọc lại cả hai template AI. Import bằng `/api/saved_objects/_import`, API báo 8 mục thành công và đọc lại được cả 8. Dashboard **SOC — Ưu tiên cảnh báo AI**, ID `siem-ai-soc-g`, mở tại `https://wazuh.dashboard:18443/app/dashboards#/view/siem-ai-soc-g`.
- Khởi động `soc-local-ai`, dùng writer chuyên dụng, cấu hình G, indexer sink, `restart: unless-stopped`, checkpoint riêng. Manager có 537 dòng alert. Indexer sau lần nạp đầu có **537 alert và 17 incident**, ledger `sent=576`, pending và dead-letter đều 0.
- Lưu bản sao SQLite nhất quán và các danh sách ID trước/sau ở `~/siem-ai/gd-restart-20261209-141201-pVXu/`. Restart riêng container AI, đối chiếu toàn bộ ID. **537→537 alert, 17→17 incident, 0 ID trùng, 0 ID mất.** Checkpoint giữ sequence 12, inode 404811 và offset 1062763. Sau kiểm tra, dùng `docker stop soc-local-ai-preview` và chạy `soc_status.sh`, đạt 6/6.
- Ba incident đứng đầu có suffix ID `17`, `16`, `01` theo thứ tự G, với priority key tương ứng `1012934`, `7999`, `7962`. Incident `17` có severity tối đa 12, điểm bất thường phiên 93,45 và 18 alert thành viên.
- Đối chiếu trực tiếp qua Indexer. Alert Wazuh `1796823868.1600509`, rule `100110`, có tài liệu AI cùng alert ID và thuộc incident `soc-local-indexer-01:00000000000000000017`. Đây là alert SSH đã thấy trên Dashboard và được nạp từ log có sẵn khi service Indexer mới khởi động.
- Kiểm `holdout_eval.py` trên Indexer thật bằng cửa sổ SSH smoke 20:44–20:45 giờ Việt Nam, đọc và đối chiếu thành công 21 alert thuộc 4 incident. Đây là kiểm thử đường truy vấn và metric, tách khỏi bộ holdout đánh giá mô hình.
- Rollback service dùng `docker stop soc-local-ai` rồi `docker start soc-local-ai-preview`. Backup trạng thái cũ có trước khi cài template và Dashboard. Thao tác rollback các cấu hình G-D chỉ áp dụng lên template, saved object và tài nguyên writer đã tạo cho AI.

### H-3 · Xác minh lại qua Indexer với sự kiện mới

Victim bị VirtualBox ghi nhận `aborted` khi bắt đầu kiểm thử. Khởi động lại bằng `VBoxManage startvm ... --type headless`, chờ SSH lên, sau đó xác nhận agent kết nối Host-only từ `192.168.56.104` đến Manager. Một lần xác thực SSH localhost có kiểm soát với tên thử không tồn tại tạo hai alert rule 5710. Đối chiếu alert đầu ID `1796825696.1611753` và incident `soc-local-indexer-01:00000000000000000019`.

| Mốc | Giờ Việt Nam | Từ lúc bắt đầu thử |
| --- | --- | ---: |
| Bắt đầu SSH localhost | 21:14:53.747 | 0 s |
| Timestamp alert Wazuh đầu tiên | 21:14:56.818 | 3,071 s |
| Timestamp AI chấm xong | 21:14:57.172 | 3,425 s |
| Truy vấn thấy alert trong index gốc | 21:15:02.277 | 8,530 s |
| Truy vấn thấy tài liệu alert AI | 21:15:02.319 | 8,572 s |
| Truy vấn thấy incident đã cập nhật | 21:15:02.333 | 8,586 s |

Chênh timestamp alert đến chấm AI là **354 ms**. Ba mốc cuối là thời điểm truy vấn thấy tài liệu. Sau lượt thử, `soc_status.sh` đạt **6/6**, Indexer có **549 alert AI và 19 incident**. Hai phần còn chờ là IP tĩnh/kiểm thử Suricata từ Kali và cấu hình auditd cần xác thực `sudo` trên victim.

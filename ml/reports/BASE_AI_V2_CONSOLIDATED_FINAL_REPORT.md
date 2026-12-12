# Base AI V2 Host · Báo cáo tổng hợp cuối giai đoạn

**12/12/2026 · `EXPERIMENTAL_SHADOW_MODE`.** H-G2 Pooled đã được kiểm chứng vận hành trên Wazuh Manager live trong một phiên có phạm vi nhỏ. Chất lượng ưu tiên cảnh báo chưa đạt điều kiện triển khai chính thức. Wazuh Severity tiếp tục là thứ tự ưu tiên vận hành. [Trạng thái V2](../v2/STATUS.md) · [Báo cáo live](BASE_AI_V2_LIVE_EVALUATION_REPORT.md)

## Các tập dữ liệu và phép đánh giá

| Pha | Dữ liệu | Kết quả và phạm vi sử dụng |
| --- | --- | --- |
| Admission | 7 Local acquisition độc lập theo split, 2.631 Manager alert | Fit/Calibration/Evaluation lần lượt có 3/2/2 acquisition. Official preflight `READY`, 0 rejected. Biên bản phê duyệt khớp SHA-256 review map. |
| Fit và Calibration | 504 dòng Fit warm được chọn từ 1.493 raw. 365 dòng Calibration warm từ 407 raw | H-G2 dùng 20 feature lịch sử. H-G3 thêm 45 feature context. Forest học từ Fit, ECDF lấy từ Calibration. Hai lần chạy tái lập cả 10 artifact từng byte. |
| Evaluation kỹ thuật | 2 capture độc lập, 731 Manager alert, 679 Host mục tiêu, 469 warm có điểm | H-G2 Pooled, H-G2 Family-specific và H-G3 Pooled đạt gate kỹ thuật. H-G3 Family-specific có chênh median **0,538** so với trần **0,25**. |
| AI-assisted ranking | 679 quyết định trên cohort Host đã khóa, giao so sánh có 469 alert | Hai AI reviewer đồng thuận 679/679, weighted κ **1,000**. Có 8 relevant và 671 nonrelevant toàn cohort, gồm 8 relevant và 461 nonrelevant trong giao. AI-assisted support dưới sàn 10 relevant. Human Analyst Review vẫn chưa hoàn tất. |
| Semantic feasibility offline | 1.900 raw alert của Fit và Calibration, có cả dòng chưa warm | Nối causal 339/481 PAM open, 465/484 PAM close và 252/252 FIM modify/delete. Cả 481 authentication có outcome đều là public key thành công. Prototype ghi nhận correlation và khoảng trống telemetry. |
| Replay vận hành offline | Phát lại hai capture Evaluation sẵn có qua adapter frozen | **731/731** dòng output và **469/469** cặp raw anomaly/ECDF khớp. Coverage **64,16%** toàn Manager, **69,07%** trong 679 Host mục tiêu. Có 262 fallback. Protected lane, lỗi nguồn, rotation/origin và restart được kiểm trong bộ kiểm thử offline. |
| Smoke test live WSL | 27 alert mới trong phiên Agent 001, 22 Host Access, 4 FIM, 1 System Security | **27/27** ID parity, 14 scored (**51,85%** coverage toàn luồng), 13 fallback. Worker restart 24 → 27 dòng, 11 → 14 scored, không reset history. Semantic Context **26/27**. Phiên chỉ dùng để đánh giá vận hành và telemetry. |

Replay offline dùng lại đúng hai acquisition Evaluation, vì vậy không tạo thêm tập kiểm định độc lập. Khác biệt coverage offline/live mô tả hai luồng có thành phần alert và lịch sử khởi động khác nhau. [Thí nghiệm Local Host](BASE_AI_V2_LOCAL_HOST_EXPERIMENT_REPORT.md) · [Preflight chính thức](../../../datasets/local-adaptation/manifests/.evaluation-review.59yxk9QU/official-preflight.json) · [Semantic feasibility](BASE_AI_V2_SEMANTIC_FEATURE_FEASIBILITY.md) · [Replay offline](BASE_AI_V2_SHADOW_MODE_READINESS.md) · [Báo cáo live](BASE_AI_V2_LIVE_EVALUATION_REPORT.md)

## Chất lượng ranking còn thiếu

| Ứng viên hoặc baseline | Precision@10 | nDCG@10 |
| --- | ---: | ---: |
| H-G2 Pooled | 0,000 | 0,00000 |
| H-G2 Family-specific | 0,000 | 0,00000 |
| H-G3 Pooled | 0,000 | 0,00000 |
| Wazuh Severity | 0,000 | 0,00000 |
| Behavioral Heuristic | 0,100 | 0,03924 |

Ba ứng viên bỏ sót cả tám relevant alert ở top 10 của giao so sánh. Heuristic đưa một relevant alert vào top 10. Chẩn đoán offline ghi nhận forest ưu tiên hành vi hiếm dù routine, mật độ lịch sử có biến trùng và nhóm context H-G3 không phân tách các cặp đã đối sánh. Một phần evidence reviewer dùng chỉ có ngoài luồng inference. Đồng thuận của hai AI reviewer cho biết mức nhất quán trong bộ nhãn thăm dò. Reviewer con người chưa xác nhận các nhãn này và official human ranking gate **chưa được thông qua**. Các chỉ số trên giữ nguyên theo report đã khóa. [AI-assisted ranking](BASE_AI_V2_AI_ASSISTED_RANKING_EVALUATION.md) · [Phân tích nguyên nhân](BASE_AI_V2_RANKING_FAILURE_ANALYSIS.md) · [Protocol và gate](BASE_AI_V2_SINGLE_HOST_ADAPTATION_PROTOCOL.md)

## Trạng thái chức năng và điều kiện còn thiếu

| Chức năng | Trạng thái cuối giai đoạn |
| --- | --- |
| Ingest Host, checkpoint, scoring frozen, severity fallback, giữ tất cả alert | Đã kiểm offline và xác nhận trong phiên live. Trong 27 alert có 10 thiếu warm, 2 late, 1 unsupported. Coverage chỉ đo phần có điểm. |
| Hiệu năng và worker recovery | Live P50/P95 model + ECDF + hybrid **22,505/98,784 ms**. Manager-to-result proxy **3,158/8,852 giây**. RSS peak **137.772 KiB**. Restart worker có evidence đối chiếu. Tải dài hạn, SLA, Manager restart và rotation vẫn cần live evidence. |
| Severity chính thức và protected lane | Wazuh Severity tiếp tục quyết định thứ tự chính thức. Hybrid chỉ quan sát và so sánh. Protected lane `level ≥12` qua fixture offline, severity tối đa trong phiên live là 7. |
| Semantic Context | SSH/PAM và FIM lifecycle có evidence live. Còn thiếu SSH action outcome, xác nhận authentication rejection từ raw nguồn, cặp outcome privilege có đối chứng và FIM actor/process. Prototype chạy song song. Forest frozen không dùng các feature mới. |
| Network | Chưa được kiểm chứng live. Phạm vi scoring H-G2 Pooled local giới hạn ở Host Access và File Integrity của observer `wazuh-manager/001`. |
| Ưu tiên cảnh báo chính thức | Chưa đạt điều kiện. Cần bộ nhãn độc lập đủ support và kết quả theo ranking gate hiện hành để đánh giá chất lượng ưu tiên. Không có production readiness hoặc promotion từ phiên live. |

H-G2 Pooled là bundle kỹ thuật frozen cho Shadow Mode. Nghiên cứu V1/V2 tiếp theo có thể dùng bundle này như đối chứng anomaly và giữ Semantic Context như tín hiệu riêng. Giai đoạn hiện tại kết thúc với **khả năng vận hành live đã được xác nhận trong phạm vi smoke test và chất lượng ranking chưa đủ để triển khai ưu tiên chính thức**. [Context transfer](BASE_AI_V2_CONTEXT_TRANSFER.md)

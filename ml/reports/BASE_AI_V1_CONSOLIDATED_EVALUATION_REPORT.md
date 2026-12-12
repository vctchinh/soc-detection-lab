# Base AI V1 · Đánh giá local tổng hợp ngày 07/12/2026

Frozen V1 `002` **PASS cho offline compatibility trên captures đã kiểm**. Có thể dùng sidecar trong lab để nối bản ghi gốc với gợi ý phase/event, thấy vocabulary chưa gặp và tìm ca cần review. Cả hai winner có nhãn điểm cao trên ICMP benign; Annotation xử lý một phần SSH OOT bằng abstain nhưng vẫn gán nhiều event SSH thành web discovery hoặc sudo. Chất lượng multiclass và giá trị tăng thêm cho SOC chưa đủ bằng chứng.

## Coverage và unseen

Mỗi ô trình bày **accepted / abstain / unseen**. `Unseen` đếm dòng có ít nhất một category ngoài train vocabulary kể cả abstain. Cả bốn candidate có output bằng input trên từng tập, zero unsupported/duplicate. Cold là một bản sao của warm seq 8; các mẫu số chính dùng warm để tránh đếm trùng.

| Tập | N | Interval winner | Interval rule-only | Annotation winner | Annotation rule-only |
| --- | ---: | ---: | ---: | ---: | ---: |
| Historical, 20 run | 934 | 150 / 784 / 779 | 79 / 855 / 779 | 603 / 331 / 37 | 934 / 0 / 926 |
| BEN-01 | 1 | 1 / 0 / 1 | 0 / 1 / 1 | 1 / 0 / 1 | 1 / 0 / 1 |
| BEN-NATIVE-01 | 9 | 9 / 0 / 3 | 9 / 0 / 3 | 9 / 0 / 0 | 9 / 0 / 3 |
| BEN-EVE-WARM-01 | 11 | 11 / 0 / 8 | 6 / 5 / 8 | 11 / 0 / 5 | 11 / 0 / 8 |
| **Tổng unique local** | **955** | **171 / 784 / 791** | **94 / 861 / 791** | **624 / 331 / 43** | **955 / 0 / 938** |
| EVE target cold, đối chứng | 1 | 1 / 0 / 1 | 0 / 1 / 1 | 1 / 0 / 1 | 1 / 0 / 1 |

Coverage accepted lịch sử là 16,06% Interval và 64,56% Annotation; 788/934 là Wazuh native thuộc các run SSH, 146 là EVE. Interval gặp SID unseen ở toàn bộ EVE lịch sử. Annotation gặp `app_protocol` unseen ở 33 dòng lịch sử. Trên EVE ICMP fresh, `protocol=icmp` và `dst_port_bucket=zero` ngoài vocabulary của hai winner, cùng rule/SID đối với Interval. Độ phủ này mô tả cả detector mix và quyết định scoring. [Lịch sử](BASE_AI_V1_LOCAL_EVALUATION_REPORT.md) · [Baseline](BASE_AI_V1_BASELINE_COMPARISON_REPORT.md) · [Fresh (catalog)](../../MODEL_ARTIFACT_CATALOG.md#evidence)

## Ngữ nghĩa và so sánh theo cặp

| Ca / cohort | Quan sát có ground truth | Đối chiếu winner với rule-only |
| --- | --- | --- |
| Sáu ICMP thuộc BEN-01 và warm | Echo request BENIGN, OOT với Annotation. | Interval winner accepted `network_service_recon` 6/6, rule-only abstain 6/6. Annotation winner và rule-only accepted `service_scan` 6/6. |
| Native PID 6081 | Event sudo `id` IN theo Annotation; hai PAM session OOT ở cấp lệnh; cả ba thuộc thao tác BENIGN. | Hai Interval accepted `privilege_change` trên cả ba. Hai Annotation phù hợp loại event trên dòng lệnh; đều gán nhãn lệnh điểm cao trên hai PAM event nếu đọc từng dòng. |
| 468 dòng SSH, sweep theo nội dung source log | OOT theo Annotation, phase Interval chưa xác định. | Annotation winner abstain 204, accepted 264 gồm 235 `dirb` và 29 sudo; một accepted ≥ 0,90. Rule-only accepted `dirb` 468/468. Hai Interval cùng abstain toàn bộ. |
| Bốn dòng SSH hậu kiểm | OOT theo source message, cohort chọn sau khi xem kết quả. | Annotation winner accepted sudo 90,46207%; rule-only accepted `dirb` 57,57118%. |
| 69 EVE ở episode HTTP/Google APIs beacon | Ứng viên OOT; ground truth hành vi còn UNCERTAIN. | 69/71 accepted thêm của Interval winner so với baseline thuộc hai nhóm này; Annotation winner và rule-only đều accepted `service_scan` ở cả 69. Chưa đủ căn cứ tính đây là lỗi event/phase đã xác minh. |

Ở lịch sử, Interval winner và rule-only đồng thuận cùng lớp khi cùng accepted (79 dòng). Annotation có 524 cặp cùng accepted cùng lớp, 79 cùng accepted khác lớp, và 331 winner abstain khi baseline accepted. Trên 468 SSH đã lọc bằng nội dung log, winner giảm 204 lần gán lớp OOT so với baseline; vẫn còn 264 gán lớp sai loại event. AIT regression Macro-F1 45,38% Interval và 80,60% Annotation phản ánh hai label policy AIT riêng. Accuracy, precision, recall và F1 multiclass local để **BLOCKED**. [Cohort đã khóa và kết quả (catalog)](../../MODEL_ARTIFACT_CATALOG.md#evidence) · [Đánh giá AIT](AIT_BASE_AI_V1_RETRAIN_REPORT.md)

## Tác động history

Trên 934 alert lịch sử, Annotation RF đổi vector 906 dòng, top class 704 dòng và chuyển accepted→abstain 331 dòng. Interval giữ toàn bộ vector vì contract không có history. Warm fresh có 4 prior EVE thật; điểm Annotation `service_scan` tăng 4,78282 điểm phần trăm trên ping đích, không đổi accepted. Cả hai baseline giữ vector. So sánh Annotation RF và Logistic rule-only thay cả estimator lẫn feature; phép warm/cold trên chính RF giữ estimator và cô lập tác động state. Hiệu quả history trên chất lượng in-taxonomy và đại diện live còn BLOCKED. [Behavioral evaluation](BASE_AI_V1_BEHAVIORAL_EVALUATION_REPORT.md)

## Giá trị cho analyst và giới hạn sử dụng

Trong lab, sidecar có thể giúp nối alert với provenance, ưu tiên rà những nguồn có unseen và nhóm điểm cao thiếu đồng thuận. Khi xử lý ICMP, sudo và SSH, analyst vẫn cần đọc source event và ngữ cảnh vận hành để tránh gán phase hoặc điều hướng điều tra sai. Chưa có đo paired analyst về thời gian xử lý, độ chính xác routing hay hiệu quả realtime. Điểm lớp của V1 có điều kiện trên taxonomy và threshold freeze; hiện tượng high-score OOT/BENIGN khiến điểm này thiếu căn cứ để dùng làm severity hoặc xác suất tấn công. [Root cause](BASE_AI_V1_ROOT_CAUSE_ANALYSIS.md) · [Thiết kế V2](BASE_AI_V2_DESIGN_PLAN.md)

# AIT Base AI V1 · Báo cáo thực nghiệm

> Các đường dẫn `ml/artifacts/` bên dưới là đường dẫn local của lần chạy đã báo cáo. Git chỉ lưu source và báo cáo. Dùng [hướng dẫn tái tạo artifact](../README.md#tái-tạo-artifact-v1) sau khi nhận dataset qua kênh chia sẻ của nhóm.

Ngày 04/12/2026. Hai benchmark offline có target riêng. Kết quả đo khả năng dự đoán label trong cohort đã xác định. Wazuh raw local dùng để đo khả năng tương thích và hiệu năng inference.

Xem [báo cáo pipeline](AIT_BASE_AI_V1_PIPELINE_REPORT.md) về gate, nguồn và sampling. Peak RSS là high-water của process, có thể gồm bộ nhớ từ candidate trước đó trong cùng lần fit tuần tự.

Pilot Logistic Regression đầu tiên với L-BFGS, C=1 và giới hạn 500 vòng lặp chạm trần hội tụ. Base training đã dừng tại gate. Lần chạy lại dùng L-BFGS với C=0,2, tol=0,001 và tối đa 2.000 vòng, giữ nguyên split và seed. Nhật ký pilot đầu tiên `ml/artifacts/work/run-v1.log`.

Lượt test đầu của cả hai policy đọc lại thứ tự nhóm từ các khóa JSON đã sắp xếp. Kết quả đó bị vô hiệu. Evaluator sửa dùng thứ tự class ghi trong metadata và được kiểm lại bằng regression test. Chấm lại đúng winner đã freeze trên cùng test, giữ nguyên model, validation, threshold và corpus. Lượt lỗi nằm trong `superseded-evaluation/` của mỗi run. Chỉ các kết quả test đã sửa xuất hiện trong báo cáo này.

## Policy Interval

Winner validation **rule_aware**. Tiêu chí là macro-F1, tiếp theo balanced accuracy và log loss khi hòa. Ngưỡng abstention 0.80 cố định trước khi mở test. Chọn trong các ngưỡng có ít nhất 80% coverage trên validation, tối đa hóa độ chính xác trên số hàng được nhận. Đo calibration trên xác suất nguyên gốc của mô hình.

Pilot dùng 12,000 hàng train. `rule_aware_behavior` có validation macro-F1 0.3598 và peak RSS 223.4 MiB. `random_forest` có validation macro-F1 0.3697 và peak RSS 249.0 MiB.

| Candidate | Validation macro-F1 | Balanced acc. | Weighted-F1 | Log loss | ECE | Coverage | Giây | RSS MiB |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| context | 0.2365 | 0.3987 | 0.9901 | 0.1833 | 0.1416 | 0.9883 | 3.5 | 228.8 |
| context_behavior | 0.3456 | 0.4381 | 0.9941 | 0.0351 | 0.0033 | 0.9895 | 5.6 | 233.1 |
| dummy | 0.1659 | 0.1667 | 0.9864 | 0.1539 | 0.1087 | 1.0000 | 3.0 | 224.3 |
| random_forest | 0.3947 | 0.4079 | 0.9936 | 0.2167 | 0.1769 | 0.9884 | 7.9 | 233.9 |
| rule_aware | 0.3983 | 0.4079 | 0.9936 | 0.2237 | 0.1788 | 0.9885 | 5.8 | 229.0 |
| rule_aware_behavior | 0.3477 | 0.4212 | 0.9941 | 0.0337 | 0.0027 | 0.9897 | 7.9 | 233.1 |
| rule_only | 0.3976 | 0.4052 | 0.9936 | 0.2241 | 0.1825 | 0.9885 | 3.8 | 225.2 |

**VERIFIED trên validation.** History đổi macro-F1 của context từ 0.2365 thành 0.3456, và của rule-aware từ 0.3983 thành 0.3477. Đối chứng rule-only đạt 0.3976. Cần kiểm chênh lệch này trên scenario mới trước khi suy rộng.

| Tập | Rows | Macro-F1 | Bal acc. | Weighted-F1 | Log loss | Brier | ECE | Coverage | Acc. nếu nhận |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Validation | 419,723 | 0.3983 | 0.4079 | 0.9936 | 0.2237 | 0.0760 | 0.1788 | 0.9885 | 0.9999 |
| Test | 439,631 | 0.4538 | 0.4610 | 0.9935 | 0.2174 | 0.0758 | 0.1787 | 0.9877 | 0.9999 |

### Validation theo lớp

| Lớp | N | Precision | Recall | F1 | AP |
| --- | --- | --- | --- | --- | --- |
| credential_activity | 800 | 0.0766 | 0.1025 | 0.0877 | 0.0791 |
| exfiltration_window | 2,301 | 0.6709 | 0.5902 | 0.6280 | 0.6115 |
| network_service_recon | 623 | 0.1612 | 0.3371 | 0.2181 | 0.1464 |
| privilege_change | 43 | 0.8125 | 0.3023 | 0.4407 | 0.3102 |
| web_access_execution | 34 | 0.0089 | 0.1176 | 0.0165 | 0.0091 |
| web_recon | 415,922 | 0.9999 | 0.9974 | 0.9987 | 0.9999 |

Confusion matrix, mỗi hàng là nhãn và mỗi cột là dự đoán top-1 trước abstention.

| Nhãn | network_service_recon | web_recon | credential_activity | web_access_execution | privilege_change | exfiltration_window |
| --- | --- | --- | --- | --- | --- | --- |
| network_service_recon | 210 | 18 | 165 | 81 | 0 | 149 |
| web_recon | 771 | 414,835 | 126 | 62 | 0 | 128 |
| credential_activity | 307 | 2 | 82 | 62 | 0 | 347 |
| web_access_execution | 8 | 0 | 4 | 4 | 0 | 18 |
| privilege_change | 6 | 0 | 0 | 0 | 13 | 24 |
| exfiltration_window | 1 | 4 | 693 | 242 | 3 | 1,358 |

| Scenario | N | Macro-F1 | Balanced acc. | Coverage |
| --- | --- | --- | --- | --- |
| harrison | 419,723 | 0.3983 | 0.4079 | 0.9885 |

| Alert type | N | Macro-F1 | Balanced acc. |
| --- | --- | --- | --- |
| seen | 419,723 | 0.3983 | 0.4079 |
| unseen | 0 | N/A | N/A |

Cohort outside-window có 96,501 alert, điểm top-1 trung bình 0.3892. Dữ liệu background này chưa có nhãn dùng cho FPR.

| Scenario | Phase gốc | Episode | N | Top-1 recall của lớp thuộc episode | Coverage |
| --- | --- | --- | --- | --- | --- |
| harrison | network_scans | 21 | 184 | 0.4348 | 0.0000 |
| harrison | service_scans | 22 | 439 | 0.2961 | 0.0934 |
| harrison | wpscan | 23 | 4,836 | 0.9948 | 0.9948 |
| harrison | dirb | 24 | 411,086 | 0.9974 | 0.9974 |
| harrison | webshell | 25 | 23 | 0.0870 | 0.0000 |
| harrison | cracking | 26 | 800 | 0.1025 | 0.0025 |
| harrison | reverse_shell | 27 | 11 | 0.1818 | 0.0000 |
| harrison | privilege_escalation | 28 | 43 | 0.3023 | 0.3023 |
| harrison | dnsteal | 30 | 2,301 | 0.5902 | 0.0017 |

Nhầm lẫn top-1 có số hàng cao nhất gồm web_recon → network_service_recon (771), exfiltration_window → credential_activity (693), credential_activity → exfiltration_window (347). Đọc cùng recall, support từng lớp và slice scenario do các lớp web áp đảo số hàng.

### Test theo lớp

| Lớp | N | Precision | Recall | F1 | AP |
| --- | --- | --- | --- | --- | --- |
| credential_activity | 1,464 | 0.3609 | 0.3750 | 0.3678 | 0.3284 |
| exfiltration_window | 2,666 | 0.5856 | 0.6084 | 0.5968 | 0.5664 |
| network_service_recon | 340 | 0.1565 | 0.3088 | 0.2077 | 0.2969 |
| privilege_change | 44 | 0.6897 | 0.4545 | 0.5479 | 0.4602 |
| web_access_execution | 47 | 0.0019 | 0.0213 | 0.0035 | 0.0141 |
| web_recon | 435,070 | 0.9999 | 0.9977 | 0.9988 | 0.9999 |

Confusion matrix, mỗi hàng là nhãn và mỗi cột là dự đoán top-1 trước abstention.

| Nhãn | network_service_recon | web_recon | credential_activity | web_access_execution | privilege_change | exfiltration_window |
| --- | --- | --- | --- | --- | --- | --- |
| network_service_recon | 105 | 57 | 96 | 52 | 0 | 30 |
| web_recon | 560 | 434,055 | 246 | 8 | 0 | 201 |
| credential_activity | 6 | 1 | 549 | 36 | 0 | 872 |
| web_access_execution | 0 | 0 | 25 | 1 | 0 | 21 |
| privilege_change | 0 | 0 | 0 | 0 | 20 | 24 |
| exfiltration_window | 0 | 2 | 605 | 428 | 9 | 1,622 |

| Scenario | N | Macro-F1 | Balanced acc. | Coverage |
| --- | --- | --- | --- | --- |
| santos | 9,152 | 0.4781 | 0.4648 | 0.8499 |
| wilson | 430,479 | 0.4523 | 0.4673 | 0.9906 |

| Alert type | N | Macro-F1 | Balanced acc. |
| --- | --- | --- | --- |
| seen | 439,631 | 0.4538 | 0.4610 |
| unseen | 0 | N/A | N/A |

Cohort outside-window có 202,791 alert, điểm top-1 trung bình 0.3536. Dữ liệu background này chưa có nhãn dùng cho FPR.

| Scenario | Phase gốc | Episode | N | Top-1 recall của lớp thuộc episode | Coverage |
| --- | --- | --- | --- | --- | --- |
| santos | network_scans | 31 | 64 | 0.0000 | 0.0000 |
| santos | service_scans | 32 | 55 | 0.5091 | 0.7818 |
| santos | dirb | 33 | 4,459 | 0.9984 | 0.9984 |
| santos | wpscan | 34 | 3,272 | 0.9976 | 0.9979 |
| santos | webshell | 35 | 11 | 0.0909 | 0.0909 |
| santos | cracking | 36 | 580 | 0.2586 | 0.0103 |
| santos | reverse_shell | 37 | 3 | 0.0000 | 0.0000 |
| santos | privilege_escalation | 38 | 22 | 0.4545 | 0.4545 |
| santos | dnsteal | 40 | 686 | 0.7711 | 0.0015 |
| wilson | network_scans | 70 | 98 | 0.0000 | 0.0000 |
| wilson | service_scans | 71 | 123 | 0.6260 | 0.7724 |
| wilson | wpscan | 72 | 3,217 | 0.9897 | 0.9897 |
| wilson | dirb | 73 | 424,122 | 0.9977 | 0.9977 |
| wilson | webshell | 74 | 20 | 0.0000 | 0.0000 |
| wilson | cracking | 75 | 884 | 0.4514 | 0.0068 |
| wilson | reverse_shell | 76 | 13 | 0.0000 | 0.0000 |
| wilson | privilege_escalation | 77 | 22 | 0.4545 | 0.4545 |
| wilson | dnsteal | 79 | 1,980 | 0.5520 | 0.0005 |

Nhầm lẫn top-1 có số hàng cao nhất gồm credential_activity → exfiltration_window (872), exfiltration_window → credential_activity (605), web_recon → network_service_recon (560). Đọc cùng recall, support từng lớp và slice scenario do các lớp web áp đảo số hàng.

Winner được freeze trước test. Test theo thứ tự lớp đã sửa mất 4.25 s, peak RSS 227.6 MiB. Test metrics và slices `ml/artifacts/ait-base-ai-v1/interval-001/test.json`.

Reload joblib trong process CLI mới đối chiếu 128 dự đoán với bản trước serialize. Sai khác xác suất tối đa 0, lớp top-1 trùng toàn bộ. Evidence reload `ml/artifacts/ait-base-ai-v1/interval-001/reload.json`.

Shadow replay trên 934 alert Wazuh raw, 0 unsupported, 0 duplicate, 784 abstain và 779 hàng có category mới. Throughput 2,825 alert/s. Latency batch p50 6.50 ms, p95 17.73 ms ở batch tối đa 128. Local chưa có nhãn event độc lập. Thống kê shadow `ml/artifacts/ait-base-ai-v1/interval-001/shadow.json`, JSONL prediction `ml/artifacts/work/shadow-interval.jsonl`.

Bundle `ait-base-ai-v1/interval-001/rule_aware` chứa fitted model, preprocessing, versions, dataset/split/sampling manifests, policy, SHA-256, dependency versions và git commit `fc83ff88f0b8ca26d963dc81a8ca66a43987ab14`. Checksums bundle `ml/artifacts/ait-base-ai-v1/interval-001/rule_aware/SHA256.json`, Validation selection `ml/artifacts/ait-base-ai-v1/interval-001/selection.json`, Validation metrics `ml/artifacts/ait-base-ai-v1/interval-001/rule_aware/metrics.json`.

## Policy Annotation

Winner validation **random_forest**. Tiêu chí là macro-F1, tiếp theo balanced accuracy và log loss khi hòa. Ngưỡng abstention 0.50 cố định trước khi mở test. Chọn trong các ngưỡng có ít nhất 80% coverage trên validation, tối đa hóa độ chính xác trên số hàng được nhận. Đo calibration trên xác suất nguyên gốc của mô hình.

Pilot dùng 12,000 hàng train. `rule_aware_behavior` có validation macro-F1 0.4969 và peak RSS 211.3 MiB. `random_forest` có validation macro-F1 0.4998 và peak RSS 233.6 MiB.

| Candidate | Validation macro-F1 | Balanced acc. | Weighted-F1 | Log loss | ECE | Coverage | Giây | RSS MiB |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| context | 0.2307 | 0.6917 | 0.0003 | 0.8161 | 0.4706 | 1.0000 | 2.6 | 214.9 |
| context_behavior | 0.7975 | 0.9898 | 0.9740 | 0.5879 | 0.4316 | 1.0000 | 4.8 | 215.0 |
| dummy | 0.2485 | 0.2500 | 0.9825 | 0.6994 | 0.4912 | 1.0000 | 2.5 | 210.9 |
| random_forest | 0.8696 | 0.9966 | 0.9913 | 0.5702 | 0.4237 | 1.0000 | 6.3 | 216.1 |
| rule_aware | 0.5077 | 0.6922 | 0.1372 | 1.0808 | 0.5444 | 1.0000 | 3.8 | 214.9 |
| rule_aware_behavior | 0.4935 | 0.7496 | 0.1372 | 0.8266 | 0.5470 | 1.0000 | 5.7 | 215.2 |
| rule_only | 0.5077 | 0.6922 | 0.1372 | 1.0845 | 0.5444 | 1.0000 | 2.6 | 211.7 |

**VERIFIED trên validation.** History đổi macro-F1 của context từ 0.2307 thành 0.7975, và của rule-aware từ 0.5077 thành 0.4935. Đối chứng rule-only đạt 0.5077. Cần kiểm chênh lệch này trên scenario mới trước khi suy rộng.

| Tập | Rows | Macro-F1 | Bal acc. | Weighted-F1 | Log loss | Brier | ECE | Coverage | Acc. nếu nhận |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Validation | 415,426 | 0.8696 | 0.9966 | 0.9913 | 0.5702 | 0.3632 | 0.4237 | 1.0000 | 0.9897 |
| Test | 434,708 | 0.8060 | 0.8659 | 0.9702 | 0.5801 | 0.3728 | 0.3982 | 1.0000 | 0.9623 |

### Validation theo lớp

| Lớp | N | Precision | Recall | F1 | AP |
| --- | --- | --- | --- | --- | --- |
| dirb | 410,575 | 1.0000 | 0.9897 | 0.9948 | 0.9999 |
| escalated_sudo_command | 10 | 0.9091 | 1.0000 | 0.9524 | 1.0000 |
| service_scan | 26 | 0.7222 | 1.0000 | 0.8387 | 0.9928 |
| wpscan | 4,815 | 0.5305 | 0.9967 | 0.6924 | 0.4318 |

Confusion matrix, mỗi hàng là nhãn và mỗi cột là dự đoán top-1 trước abstention.

| Nhãn | dirb | wpscan | service_scan | escalated_sudo_command |
| --- | --- | --- | --- | --- |
| dirb | 406,327 | 4,248 | 0 | 0 |
| wpscan | 5 | 4,799 | 10 | 1 |
| service_scan | 0 | 0 | 26 | 0 |
| escalated_sudo_command | 0 | 0 | 0 | 10 |

| Scenario | N | Macro-F1 | Balanced acc. | Coverage |
| --- | --- | --- | --- | --- |
| harrison | 415,426 | 0.8696 | 0.9966 | 1.0000 |

| Alert type | N | Macro-F1 | Balanced acc. |
| --- | --- | --- | --- |
| seen | 415,426 | 0.8696 | 0.9966 |
| unseen | 0 | N/A | N/A |

Các slice episode dùng interval làm bối cảnh thời gian cho annotation. Episode 0 nằm ngoài interval đã kê. Scenario là đơn vị độc lập cho benchmark annotation. Slice chi tiết nằm trong JSON metrics.

Nhầm lẫn top-1 có số hàng cao nhất gồm dirb → wpscan (4,248), wpscan → service_scan (10), wpscan → dirb (5). Đọc cùng recall, support từng lớp và slice scenario do các lớp web áp đảo số hàng.

### Test theo lớp

| Lớp | N | Precision | Recall | F1 | AP |
| --- | --- | --- | --- | --- | --- |
| dirb | 428,167 | 0.9922 | 0.9693 | 0.9806 | 0.9922 |
| escalated_sudo_command | 14 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| service_scan | 79 | 0.9294 | 1.0000 | 0.9634 | 1.0000 |
| wpscan | 6,448 | 0.1952 | 0.4943 | 0.2799 | 0.2417 |

Confusion matrix, mỗi hàng là nhãn và mỗi cột là dự đoán top-1 trước abstention.

| Nhãn | dirb | wpscan | service_scan | escalated_sudo_command |
| --- | --- | --- | --- | --- |
| dirb | 415,024 | 13,137 | 6 | 0 |
| wpscan | 3,261 | 3,187 | 0 | 0 |
| service_scan | 0 | 0 | 79 | 0 |
| escalated_sudo_command | 0 | 0 | 0 | 14 |

| Scenario | N | Macro-F1 | Balanced acc. | Coverage |
| --- | --- | --- | --- | --- |
| santos | 7,759 | 0.6341 | 0.7432 | 0.9988 |
| wilson | 426,949 | 0.7399 | 0.7462 | 1.0000 |

| Alert type | N | Macro-F1 | Balanced acc. |
| --- | --- | --- | --- |
| seen | 434,708 | 0.8060 | 0.8659 |
| unseen | 0 | N/A | N/A |

Các slice episode dùng interval làm bối cảnh thời gian cho annotation. Episode 0 nằm ngoài interval đã kê. Scenario là đơn vị độc lập cho benchmark annotation. Slice chi tiết nằm trong JSON metrics.

Nhầm lẫn top-1 có số hàng cao nhất gồm dirb → wpscan (13,137), wpscan → dirb (3,261), dirb → service_scan (6). Đọc cùng recall, support từng lớp và slice scenario do các lớp web áp đảo số hàng.

Winner được freeze trước test. Test theo thứ tự lớp đã sửa mất 4.47 s, peak RSS 210.6 MiB. Test metrics và slices `ml/artifacts/ait-base-ai-v1/annotation-001/test.json`.

Reload joblib trong process CLI mới đối chiếu 128 dự đoán với bản trước serialize. Sai khác xác suất tối đa 0, lớp top-1 trùng toàn bộ. Evidence reload `ml/artifacts/ait-base-ai-v1/annotation-001/reload.json`.

Shadow replay trên 934 alert Wazuh raw, 0 unsupported, 0 duplicate, 331 abstain và 37 hàng có category mới. Throughput 2,067 alert/s. Latency batch p50 13.69 ms, p95 25.31 ms ở batch tối đa 128. Local chưa có nhãn event độc lập. Thống kê shadow `ml/artifacts/ait-base-ai-v1/annotation-001/shadow.json`, JSONL prediction `ml/artifacts/work/shadow-annotation.jsonl`.

Bundle `ait-base-ai-v1/annotation-001/random_forest` chứa fitted model, preprocessing, versions, dataset/split/sampling manifests, policy, SHA-256, dependency versions và git commit `fc83ff88f0b8ca26d963dc81a8ca66a43987ab14`. Checksums bundle `ml/artifacts/ait-base-ai-v1/annotation-001/random_forest/SHA256.json`, Validation selection `ml/artifacts/ait-base-ai-v1/annotation-001/selection.json`, Validation metrics `ml/artifacts/ait-base-ai-v1/annotation-001/random_forest/metrics.json`.

## Giới hạn và Enhanced AI V2

- **VERIFIED.** Interval dùng thời đoạn làm nhãn yếu. Annotation là benchmark có điều kiện trên tập đã có annotation dương. Dấu `-` và outside-window không có nhãn benign xác minh.

- **INFERRED.** Class imbalance, template overlap và chỉ hai scenario test làm độ bất định theo lớp hiếm cao. Episode score không chứng minh khả năng tổng quát qua ruleset hoặc môi trường khác.

- **UNKNOWN.** Parity clock khả dụng live, hiệu năng trên alert local ngoài taxonomy, tỷ lệ false positive thật và độ tin cậy khi dùng risk/priority.

- Enhanced AI V2 cần annotation local độc lập, parity test trên feed shadow được phép, thêm scenario và dữ liệu dương/âm đã xác minh. Tách policy risk/priority khỏi xác suất nhóm phase và chỉ đánh giá sau khi có tiêu chí SOC.

## Trạng thái

**AIT BASE AI V1 – TRAINED, EVALUATED AND VERSIONED – EXPERIMENTAL.** Policy interval, annotation đã hoàn tất train, test, reload và local shadow replay.

Artifact giữ trạng thái candidate thử nghiệm. Không có promotion tự động hoặc ghi Wazuh Indexer.

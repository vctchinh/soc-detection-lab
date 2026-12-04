# AIT Base AI V1 · Clean retraining

Ngày 05/12/2026. Hai mô hình **experimental**, huấn luyện từ fresh cache TXT. Pilot 12.000 và training 32.000 mẫu mỗi policy, seed 1729. Train fox/russellmitchell/shaw/wardbeck/wheeler, validation harrison, test hồi quy santos/wilson. Logistic L-BFGS C=0,2, tol=0,001, max_iter=2.000. Random Forest 64 cây, depth 10, min leaf 12, balanced_subsample. Chọn bằng Macro-F1 validation với các tiêu chí phụ V1. Test scenarios đã được đánh giá ở V1. Dùng đúng split trước đây để so hồi quy.

## Policy Interval

Winner **rule_aware**. Taxonomy 6 lớp: `network_service_recon`, `web_recon`, `credential_activity`, `web_access_execution`, `privilege_change`, `exfiltration_window`.

| Pilot candidate | Mẫu | Val Macro-F1 | Giây | High-water MiB |
| --- | --- | --- | --- | --- |
| rule_aware_behavior | 12000 | 0.359839 | 4.003513 | 224.0 |
| random_forest | 12000 | 0.369685 | 3.688553 | 249.9 |

| Experiment | Val Macro-F1 | Balanced acc. | ECE | Giây | High-water MiB |
| --- | --- | --- | --- | --- | --- |
| context | 0.236530 | 0.398734 | 0.141612 | 3.275782 | 226.0 |
| context_behavior | 0.345632 | 0.438149 | 0.003272 | 5.380089 | 229.4 |
| dummy | 0.165909 | 0.166667 | 0.108694 | 3.331569 | 224.5 |
| random_forest | 0.394731 | 0.407853 | 0.176890 | 7.302384 | 231.0 |
| rule_aware | 0.398264 | 0.407853 | 0.178836 | 5.231005 | 229.4 |
| rule_aware_behavior | 0.347666 | 0.421248 | 0.002690 | 7.449573 | 229.4 |
| rule_only | 0.397639 | 0.405234 | 0.182523 | 4.010621 | 225.9 |

| Tập | Rows | Macro-F1 | Balanced acc. | Brier | ECE | Coverage |
| --- | --- | --- | --- | --- | --- | --- |
| Validation | 419723 | 0.398264 | 0.407853 | 0.076015 | 0.178836 | 0.988497 |
| Regression test | 439631 | 0.453754 | 0.460952 | 0.075820 | 0.178730 | 0.987717 |

| Test label | Support | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| network_service_recon | 340 | 0.156483 | 0.308824 | 0.207715 |
| web_recon | 435070 | 0.999862 | 0.997667 | 0.998763 |
| credential_activity | 1464 | 0.360947 | 0.375000 | 0.367839 |
| web_access_execution | 47 | 0.001905 | 0.021277 | 0.003497 |
| privilege_change | 44 | 0.689655 | 0.454545 | 0.547945 |
| exfiltration_window | 2666 | 0.585560 | 0.608402 | 0.596762 |

Confusion matrix test, hàng là nhãn và cột là dự đoán theo thứ tự taxonomy.

| Nhãn | network_service_recon | web_recon | credential_activity | web_access_execution | privilege_change | exfiltration_window |
| --- | --- | --- | --- | --- | --- | --- |
| network_service_recon | 105 | 57 | 96 | 52 | 0 | 30 |
| web_recon | 560 | 434055 | 246 | 8 | 0 | 201 |
| credential_activity | 6 | 1 | 549 | 36 | 0 | 872 |
| web_access_execution | 0 | 0 | 25 | 1 | 0 | 21 |
| privilege_change | 0 | 0 | 0 | 0 | 20 | 24 |
| exfiltration_window | 0 | 2 | 605 | 428 | 9 | 1622 |

| Scenario test | Rows | Macro-F1 | Coverage |
| --- | --- | --- | --- |
| santos | 9152 | 0.478149 | 0.849869 |
| wilson | 430479 | 0.452275 | 0.990648 |

Test mất 4.049463 s và high-water 226.8 MiB. Reload ở process mới khớp 128 hàng, max delta 0.0.

Bundle `ml/artifacts/ait-base-ai-v1/interval-002/rule_aware`. `bundle.joblib` 5,585 bytes, SHA-256 `bd47a02d22e4d6015a1791520920d427104840175b331a92bd8e95a667ba9961`. Manifest SHA-256 `b5aebde49aafd9bc8c448a73808465239b37d0f8ae3b756e91286803edcba539`. Toàn bộ thành phần đã qua verify. Validation, confusion matrix, taxonomy, preprocessing, sampling/split, provenance và resource metrics ở bundle. Test hồi quy trong run.

### Shadow replay local

| Chỉ tiêu | V1 | TXT |
| --- | --- | --- |
| rows | 934 | 934 |
| unsupported | 0 | 0 |
| scored | 8 | 8 |
| scored_with_unknown_categories | 142 | 142 |
| unknown | 784 | 784 |
| rows_with_unseen_categories | 779 | 779 |
| Supported | 934 | 934 |
| Accepted | 150 | 150 |
| Alert/s | 2824.694292 | 3040.174345 |
| Latency batch p50/p95 ms | 6.500169 / 17.733070 | 5.810902 / 17.101280 |

| Run | network_service_recon | web_recon | credential_activity | web_access_execution | privilege_change | exfiltration_window | Abstain | Unsupported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R101_scan_20261119T024745Z | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R102_scan_20261119T030144Z | 70 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R104_scan_20261119T032606Z | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R105_scan_20261119T033143Z | 1 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |
| R201_brute_20261119T045634Z | 0 | 0 | 0 | 0 | 0 | 0 | 60 | 0 |
| R202_brute_20261119T051551Z | 0 | 0 | 0 | 0 | 0 | 0 | 112 | 0 |
| R203_brute_20261119T052004Z | 0 | 0 | 0 | 0 | 4 | 0 | 232 | 0 |
| R204_brute_20261119T052618Z | 0 | 0 | 0 | 0 | 0 | 0 | 342 | 0 |
| R205_brute_20261119T053203Z | 0 | 0 | 0 | 0 | 4 | 0 | 34 | 0 |
| R301_httpbeacon_20261119T072843Z | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R302_httpbeacon_20261119T073856Z | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R303_httpbeacon_20261119T074523Z | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R304_httpbeacon_20261119T075342Z | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R305_httpbeacon_20261119T080039Z | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R401_gapis_20261119T145104Z | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R402_gapis_20261119T145703Z | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R403_gapis_20261119T150416Z | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R404_gapis_20261119T151338Z | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| R405_gapis_20261119T152018Z | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Local không có ground truth cấp event cho hai target. Shadow chỉ báo coverage, schema và hiệu năng.

## Policy Annotation

Winner **random_forest**. Taxonomy 4 lớp: `dirb`, `wpscan`, `service_scan`, `escalated_sudo_command`.

| Pilot candidate | Mẫu | Val Macro-F1 | Giây | High-water MiB |
| --- | --- | --- | --- | --- |
| rule_aware_behavior | 12000 | 0.496858 | 3.397607 | 211.4 |
| random_forest | 12000 | 0.499843 | 2.652160 | 230.4 |

| Experiment | Val Macro-F1 | Balanced acc. | ECE | Giây | High-water MiB |
| --- | --- | --- | --- | --- | --- |
| context | 0.230686 | 0.691688 | 0.470563 | 2.557991 | 216.0 |
| context_behavior | 0.797525 | 0.989796 | 0.431583 | 4.133026 | 216.0 |
| dummy | 0.248532 | 0.250000 | 0.491198 | 2.065101 | 210.8 |
| random_forest | 0.869570 | 0.996583 | 0.423721 | 5.774148 | 216.1 |
| rule_aware | 0.507724 | 0.692173 | 0.544380 | 3.208212 | 216.0 |
| rule_aware_behavior | 0.493450 | 0.749554 | 0.546975 | 5.193651 | 216.0 |
| rule_only | 0.507724 | 0.692173 | 0.544441 | 2.263599 | 214.8 |

| Tập | Rows | Macro-F1 | Balanced acc. | Brier | ECE | Coverage |
| --- | --- | --- | --- | --- | --- | --- |
| Validation | 415426 | 0.869570 | 0.996583 | 0.363245 | 0.423721 | 0.999981 |
| Regression test | 434708 | 0.805985 | 0.865891 | 0.372841 | 0.398219 | 0.999961 |

| Test label | Support | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| dirb | 428167 | 0.992204 | 0.969304 | 0.980620 |
| wpscan | 6448 | 0.195234 | 0.494262 | 0.279905 |
| service_scan | 79 | 0.929412 | 1.000000 | 0.963415 |
| escalated_sudo_command | 14 | 1.000000 | 1.000000 | 1.000000 |

Confusion matrix test, hàng là nhãn và cột là dự đoán theo thứ tự taxonomy.

| Nhãn | dirb | wpscan | service_scan | escalated_sudo_command |
| --- | --- | --- | --- | --- |
| dirb | 415024 | 13137 | 6 | 0 |
| wpscan | 3261 | 3187 | 0 | 0 |
| service_scan | 0 | 0 | 79 | 0 |
| escalated_sudo_command | 0 | 0 | 0 | 14 |

| Scenario test | Rows | Macro-F1 | Coverage |
| --- | --- | --- | --- |
| santos | 7759 | 0.634112 | 0.998840 |
| wilson | 426949 | 0.739912 | 0.999981 |

Test mất 4.015655 s và high-water 212.0 MiB. Reload ở process mới khớp 128 hàng, max delta 0.0.

Bundle `ml/artifacts/ait-base-ai-v1/annotation-002/random_forest`. `bundle.joblib` 87,556 bytes, SHA-256 `c8685832bd192f74be062c255fea065f461b8ad209a3b68d3fecee0d743ae025`. Manifest SHA-256 `35c017bf544ecf180b5481f86b2507ce36e4a4be303f3ad5ba2639e378fbc5b2`. Toàn bộ thành phần đã qua verify. Validation, confusion matrix, taxonomy, preprocessing, sampling/split, provenance và resource metrics ở bundle. Test hồi quy trong run.

### Shadow replay local

| Chỉ tiêu | V1 | TXT |
| --- | --- | --- |
| rows | 934 | 934 |
| unsupported | 0 | 0 |
| scored | 566 | 566 |
| scored_with_unknown_categories | 37 | 37 |
| unknown | 331 | 331 |
| rows_with_unseen_categories | 37 | 37 |
| Supported | 934 | 934 |
| Accepted | 603 | 603 |
| Alert/s | 2066.572143 | 2282.246383 |
| Latency batch p50/p95 ms | 13.685488 / 25.312632 | 12.838519 / 20.471478 |

| Run | dirb | wpscan | service_scan | escalated_sudo_command | Abstain | Unsupported |
| --- | --- | --- | --- | --- | --- | --- |
| R101_scan_20261119T024745Z | 0 | 0 | 1 | 0 | 0 | 0 |
| R102_scan_20261119T030144Z | 0 | 0 | 70 | 0 | 0 | 0 |
| R104_scan_20261119T032606Z | 0 | 0 | 1 | 0 | 0 | 0 |
| R105_scan_20261119T033143Z | 0 | 0 | 5 | 0 | 0 | 0 |
| R201_brute_20261119T045634Z | 12 | 0 | 0 | 13 | 35 | 0 |
| R202_brute_20261119T051551Z | 27 | 0 | 0 | 13 | 72 | 0 |
| R203_brute_20261119T052004Z | 126 | 0 | 0 | 16 | 94 | 0 |
| R204_brute_20261119T052618Z | 212 | 0 | 0 | 18 | 112 | 0 |
| R205_brute_20261119T053203Z | 6 | 0 | 0 | 14 | 18 | 0 |
| R301_httpbeacon_20261119T072843Z | 0 | 0 | 8 | 0 | 0 | 0 |
| R302_httpbeacon_20261119T073856Z | 0 | 0 | 7 | 0 | 0 | 0 |
| R303_httpbeacon_20261119T074523Z | 0 | 0 | 7 | 0 | 0 | 0 |
| R304_httpbeacon_20261119T075342Z | 0 | 0 | 8 | 0 | 0 | 0 |
| R305_httpbeacon_20261119T080039Z | 0 | 0 | 7 | 0 | 0 | 0 |
| R401_gapis_20261119T145104Z | 0 | 0 | 5 | 0 | 0 | 0 |
| R402_gapis_20261119T145703Z | 0 | 0 | 10 | 0 | 0 | 0 |
| R403_gapis_20261119T150416Z | 0 | 0 | 5 | 0 | 0 | 0 |
| R404_gapis_20261119T151338Z | 0 | 0 | 10 | 0 | 0 | 0 |
| R405_gapis_20261119T152018Z | 0 | 0 | 2 | 0 | 0 | 0 |

Local không có ground truth cấp event cho hai target. Shadow chỉ báo coverage, schema và hiệu năng.

## Trạng thái

**AIT BASE AI V1 – STABILIZED, CLEANLY RETRAINED, VERIFIED AND REPRODUCIBLE – EXPERIMENTAL.**

Không promote model. [Báo cáo ổn định](AIT_BASE_AI_V1_STABILIZATION_REPORT.md) · [Đối chiếu tái lập](AIT_BASE_AI_V1_REPRODUCIBILITY_REPORT.md).

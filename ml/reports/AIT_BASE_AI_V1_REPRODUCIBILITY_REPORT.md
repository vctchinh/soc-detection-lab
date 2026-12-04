# AIT Base AI V1 · Đối chiếu tái lập

Ngày 05/12/2026. So sánh lần chạy TXT với V1 dùng ZIP. Santos và wilson là test hồi quy đã biết. Kết quả không phải bằng chứng từ một test độc lập mới.

## Đầu vào và feature fingerprints

Các JSONL và labels.csv khớp SHA-256 với V1. Đối chiếu byte-level cho cả tám TXT với ZIP cũ xác nhận annotation inputs tương đương. Phép so này dùng manifest và các JSON kết quả, vì lệnh compare của registry phân biệt provenance ZIP và TXT.

| Scenario | SHA-256 cache V1 và TXT | Canonical rows |
| --- | --- | --- |
| fox.bin | `70c46f7de500e5cc9259af0182d6afdcfac57a5c692173d08527c85a77fa1a69` | 451,324 |
| harrison.bin | `59b96f135463dfa902f932536583e6bac7aa3884052fca7edbc5f6f609335016` | 516,226 |
| russellmitchell.bin | `462dfddf79181ebafd37621cf61ab04de3f40dcd2cfdb3a414afb6eec613189d` | 32,209 |
| santos.bin | `25a6ea3d35704e41f02a4f6affda3fd1d28d89703a1f929fc636c217f5cc5265` | 82,307 |
| shaw.bin | `87437dd1128b043809569cac29ea710d899545a09e05980b2fc32fce07e73275` | 51,694 |
| wardbeck.bin | `e20cfe59a6dad000d4b50a3f745456ff0e52e326c4d40aa649ea99783d469503` | 63,574 |
| wheeler.bin | `445c599ca226cd9d8211bfa80955ca708e0b939a5512399438d86ba80b2dd974` | 535,144 |
| wilson.bin | `9bcdf2f68583cd67084d8a4dc69603da2671aac9808573345d610ca96b61bda2` | 560,115 |

So sánh byte của từng file cache, vocabulary và episode metadata: **khớp**. Cache binary chứa row ordinal, episode, annotation code, template, dedup key và vector feature typed. Khớp SHA bao phủ các vector được đưa vào sampling.

| Counter | Số hàng |
| --- | --- |
| dedup:native | 947 |
| input:aminer | 55,558 |
| input:native | 1,986,905 |
| input:suricata_eve | 306,635 |
| input:suricata_fast | 306,723 |
| retained:native | 1,985,958 |
| retained:suricata_eve | 306,635 |

## Interval

Winner V1 `rule_aware`, winner TXT `rule_aware`. Plan khớp toàn bộ: **True**. Plan kiểm cả class support theo scenario/episode, split membership và chỉ số mẫu pilot/base.

| Lớp | Train canonical | Validation canonical | Test canonical | Pilot sample | Base sample |
| --- | --- | --- | --- | --- | --- |
| network_service_recon | 941 | 623 | 340 | 941 | 941 |
| web_recon | 848,350 | 415,922 | 435,070 | 8,232 | 28,232 |
| credential_activity | 1,382 | 800 | 1,464 | 1,382 | 1,382 |
| web_access_execution | 38 | 34 | 47 | 38 | 38 |
| privilege_change | 65 | 43 | 44 | 65 | 65 |
| exfiltration_window | 1,342 | 2,301 | 2,666 | 1,342 | 1,342 |

| Metric | V1 | TXT | Delta |
| --- | --- | --- | --- |
| Validation Macro-F1 | 0.398264 | 0.398264 | 0.000000 |
| Test macro_f1 | 0.453754 | 0.453754 | 0.000000 |
| Test balanced_accuracy | 0.460952 | 0.460952 | 0.000000 |
| Test multiclass_brier | 0.075820 | 0.075820 | 0.000000 |
| Test ece_top_label_10_bins | 0.178730 | 0.178730 | 0.000000 |
| Test coverage | 0.987717 | 0.987717 | 0.000000 |

Validation mọi experiment và test metrics/slices, gồm confusion matrices: **khớp**. Run config khớp: **True**. Dependency version khớp: **True**. Binary winner trùng SHA-256: **True**. Shadow 934 hàng khớp sau bỏ model_version: **True**.

| Bước | Giây V1 | Giây TXT | High-water MiB V1 | High-water MiB TXT |
| --- | --- | --- | --- | --- |
| context | 3.546703 | 3.275782 | 228.8 | 226.0 |
| context_behavior | 5.564292 | 5.380089 | 233.1 | 229.4 |
| dummy | 3.012174 | 3.331569 | 224.3 | 224.5 |
| random_forest | 7.888751 | 7.302384 | 233.9 | 231.0 |
| rule_aware | 5.826658 | 5.231005 | 229.0 | 229.4 |
| rule_aware_behavior | 7.887677 | 7.449573 | 233.1 | 229.4 |
| rule_only | 3.794876 | 4.010621 | 225.2 | 225.9 |

Thời gian/RSS là phép đo runtime và có thể dao động. Khác biệt metadata dự kiến gồm source manifest TXT, digest code và run ID mới.

## Annotation

Winner V1 `random_forest`, winner TXT `random_forest`. Plan khớp toàn bộ: **True**. Plan kiểm cả class support theo scenario/episode, split membership và chỉ số mẫu pilot/base.

| Lớp | Train canonical | Validation canonical | Test canonical | Pilot sample | Base sample |
| --- | --- | --- | --- | --- | --- |
| dirb | 831,874 | 410,575 | 428,167 | 5,908 | 15,908 |
| wpscan | 16,012 | 4,815 | 6,448 | 5,907 | 15,907 |
| service_scan | 153 | 26 | 79 | 153 | 153 |
| escalated_sudo_command | 32 | 10 | 14 | 32 | 32 |

| Metric | V1 | TXT | Delta |
| --- | --- | --- | --- |
| Validation Macro-F1 | 0.869570 | 0.869570 | 0.000000 |
| Test macro_f1 | 0.805985 | 0.805985 | 0.000000 |
| Test balanced_accuracy | 0.865891 | 0.865891 | 0.000000 |
| Test multiclass_brier | 0.372841 | 0.372841 | 0.000000 |
| Test ece_top_label_10_bins | 0.398219 | 0.398219 | 0.000000 |
| Test coverage | 0.999961 | 0.999961 | 0.000000 |

Validation mọi experiment và test metrics/slices, gồm confusion matrices: **khớp**. Run config khớp: **True**. Dependency version khớp: **True**. Binary winner trùng SHA-256: **True**. Shadow 934 hàng khớp sau bỏ model_version: **True**.

| Bước | Giây V1 | Giây TXT | High-water MiB V1 | High-water MiB TXT |
| --- | --- | --- | --- | --- |
| context | 2.629627 | 2.557991 | 214.9 | 216.0 |
| context_behavior | 4.805188 | 4.133026 | 215.0 | 216.0 |
| dummy | 2.475433 | 2.065101 | 210.9 | 210.8 |
| random_forest | 6.332445 | 5.774148 | 216.1 | 216.1 |
| rule_aware | 3.750497 | 3.208212 | 214.9 | 216.0 |
| rule_aware_behavior | 5.681048 | 5.193651 | 215.2 | 216.0 |
| rule_only | 2.640021 | 2.263599 | 211.7 | 214.8 |

Thời gian/RSS là phép đo runtime và có thể dao động. Khác biệt metadata dự kiến gồm source manifest TXT, digest code và run ID mới.

## Kết luận

Tái lập V1 trên cùng môi trường và split. Thay đổi nguồn từ ZIP sang TXT không đổi hàng canonical, feature, sampling hoặc kết quả.

Giữ nguyên kết quả V1 và không tái chọn model hay ngưỡng từ test. Model chỉ dùng cho nghiên cứu offline.

# AIT Base AI V1 · Ổn định pipeline

Ngày 05/12/2026. Phạm vi là migration nguồn annotation sang TXT, fresh cache và kiểm tra tái lập V1 ở chế độ offline.

## Nguồn dữ liệu được kiểm tra

Dataset root `../datasets/public/AIT-ADS/` chứa 16 JSONL trong `ait_ads/`, `labels.csv` và tám TXT trong `alerts_csv/`. Các JSON là object theo dòng, không có header bảng. Probe năm dòng đầu mỗi tệp xác nhận UTF-8/LF. `labels.csv` có cột `scenario,attack,start,end`, 79 CRLF và dòng cuối không có newline. Các TXT dùng UTF-8, LF và dấu phẩy. Header chính xác `time,name,ip,host,short,time_label,event_label`. Có đúng bảy trường trên mỗi dòng. Scenario lấy từ tên tệp đã ghim.

| JSONL / CSV | Bytes | Data rows | SHA-256 |
| --- | --- | --- | --- |
| ait_ads/fox_aminer.json | 8,879,125 | 10,581 | `3de2f6d87c843b99dbc5ca3d5225fcd42f60938187d6391dc33d01c216fffcb4` |
| ait_ads/fox_wazuh.json | 491,410,473 | 462,523 | `e03787f1a4402b034c4c2648c0632d92c5982aecaa6146837695ca7aa3023b51` |
| ait_ads/harrison_aminer.json | 8,693,273 | 10,194 | `bf10cf4aae7513f02da68b6bf5221c8bdc2a7ecffde25d534455da7f1823dd92` |
| ait_ads/harrison_wazuh.json | 632,912,134 | 583,754 | `6c5571aca9b55812f7497a929008a740515c9f866f026f25ddf94cc01ac1ad10` |
| ait_ads/russellmitchell_aminer.json | 3,411,024 | 4,056 | `f8f7698833836d0e24624d53981474795ec6f8991a1b33d5fb2e9e411c24752f` |
| ait_ads/russellmitchell_wazuh.json | 45,282,051 | 41,488 | `da4b882de7df765d4fbedd772a5bf892e7a440580d3654c585d6d124bfb94832` |
| ait_ads/santos_aminer.json | 3,634,879 | 4,266 | `45d9e531e66b047df69dfe128548e1d8f314b8c6c2df976a026cc47709b7df9f` |
| ait_ads/santos_wazuh.json | 145,438,925 | 126,513 | `df298d52ab555a75b1e6a60e80aae973e845d85ba9875d001bd2f5f4f3b5097b` |
| ait_ads/shaw_aminer.json | 1,944,470 | 2,243 | `1e18cd6b3f94ec32c72741351887f975c3157c7c271adcd5e4589617c70c161c` |
| ait_ads/shaw_wazuh.json | 74,755,213 | 68,539 | `45e34b65ce08c6a49b0ba52a4f36dbe5829d26240a2acccf8b3842201b6afca8` |
| ait_ads/wardbeck_aminer.json | 2,583,498 | 3,053 | `cc4f073ff9f7bea57b17aa263d58c7cc0b4a7a3b9499cdf3491cf1510d3a98bd` |
| ait_ads/wardbeck_wazuh.json | 96,564,119 | 88,204 | `b4e483c67e4de2a20b1b559692981e912fb83f1d1831b6e1f7e5760b16fe7117` |
| ait_ads/wheeler_aminer.json | 10,220,678 | 12,222 | `aa2f2240d627f6cd37916f1ab7ad6452edf51a01f8ab831b29f9d0e2567b357e` |
| ait_ads/wheeler_wazuh.json | 650,679,741 | 603,939 | `3dbbb2da0d190eb5d0b9384a724806c1c65d170e8e84955650b778f3019e40fc` |
| ait_ads/wilson_aminer.json | 7,570,675 | 8,943 | `08f87d83a5b4095b7fc7b2fb07ed105bc3cfd5bf23ca25529f2f1b932d51613f` |
| ait_ads/wilson_wazuh.json | 673,722,526 | 625,303 | `dddc4b891425750c25bfe7fceb95f68e0dd5bd4e93f7a1d16577024703c41478` |
| labels.csv | 3,703 | 79 + header | `633e09b42772eabbbe5b48598220860eead60b7352efb01973fc45a5034290c0` |

| TXT | Bytes | Data rows | SHA-256 |
| --- | --- | --- | --- |
| alerts_csv/fox_alerts.txt | 45,947,610 | 473,104 | `62a64013c665c42e2f1ad4f4c745e6e23990deec709b4bde467c28a0ed942de5` |
| alerts_csv/harrison_alerts.txt | 59,980,963 | 593,948 | `51bf1419247aa7252518a0ca61540154de6c1f7931aa7cfeb4e3d6e76a2a6f3e` |
| alerts_csv/russellmitchell_alerts.txt | 4,541,949 | 45,544 | `633fd686667a166a56355bc5d6d902ccf81a74f5ef557793b1fcd9a9edacee19` |
| alerts_csv/santos_alerts.txt | 13,511,868 | 130,779 | `cce927fee9ae3109c68d7b2e72e4c8b8c2ee8594adb1da81b91dc08bcb139f4d` |
| alerts_csv/shaw_alerts.txt | 7,108,834 | 70,782 | `7e8f68ee56b79a0174cd56afbb2c474443693ea2430516d7c0b745ba534f94ea` |
| alerts_csv/wardbeck_alerts.txt | 9,028,603 | 91,257 | `e2413b345215627d2e053bfe78b04c96109f051a317c6d1fcd981720dcfd500d` |
| alerts_csv/wheeler_alerts.txt | 60,344,006 | 616,161 | `18f632ffddbee98cefcaab7bf66329e628fdfa79166a79d6c4858bc531265d5c` |
| alerts_csv/wilson_alerts.txt | 62,727,753 | 634,246 | `5361cc462e5804313780ffc82c48f9b5fd59e47bf4230bac3c611d24d00b08cd` |

Mỗi TXT khớp byte với member cùng tên trong ZIP cũ. ZIP chỉ được đọc làm chứng cứ đối chiếu, đã kiểm SHA-256 `2bf1a81527a3fe15d92079a7834c9d77c5305546e15569657d2097d6294825c3`. Không có file ZIP tham gia build cache hoặc retrain. Byte parity bao gồm header, encoding, row order, timestamp, alert name, observer và event label.

| Scenario | Annotation | Dương | Dấu - | Conflict |
| --- | --- | --- | --- | --- |
| fox | 473,104 | 419,918 | 53,186 | 0 |
| harrison | 593,948 | 472,062 | 121,886 | 0 |
| russellmitchell | 45,544 | 10,962 | 34,582 | 0 |
| santos | 130,779 | 36,874 | 93,905 | 0 |
| shaw | 70,782 | 6,061 | 64,721 | 0 |
| wardbeck | 91,257 | 6,099 | 85,158 | 0 |
| wheeler | 616,161 | 430,553 | 185,608 | 0 |
| wilson | 634,246 | 434,721 | 199,525 | 0 |

Đã đối chiếu lại toàn bộ 2,655,821 dòng trước lọc nguồn theo thứ tự Wazuh rồi AMiner. Có 1,817,250 annotation dương, 838,571 dấu `-` và 0 conflict. Interval dùng `labels.csv`. Dấu `-` không được đưa vào target benign.

## Loader, cache và kiểm thử

Loader cũ dò ZIP ở root, rồi dò trong thư mục tạm. Vì root chỉ có dữ liệu đã giải nén nên lần trước dùng ZIP mà audit lưu trong `/tmp`. Loader hiện dùng TXT từ dataset root hoặc `--data-root`, inventory/SHAs ghim theo scenario, kiểm delimiter/header/encoding/column count và đối chiếu alignment. Không giữ ZIP adapter trong CLI active. Hash kiểm trước khi đọc và trong lúc stream build. Cache ghi path tương đối, hash nguồn, schema, parser, policy labels, dedup, clock và contract features.

| File | Phạm vi thay đổi |
| --- | --- |
| ml/src/siem_ml/datasets.py | TXT schema/alignment, provenance và fail-fast |
| ml/configs/datasets.json | Pin inventory tám TXT và SHA của ZIP tham chiếu |
| ml/src/siem_ml/training.py | Cache identity với policies và feature contracts |
| ml/src/siem_ml/cli.py | Giữ --data-root, bỏ --archive và đổi cache default sang ait-cache-v1-txt |
| ml/tests/test_pipeline.py | TXT schema, encoding/delimiter, missing file, portability, ordering và stale cache |
| ml/README.md, skill và Master Prompt | Cập nhật hướng dẫn dùng TXT và tránh fallback input tạm |

Unit tests active **19/19**, lịch sử UNSW **9/9**, `pip check` đạt. Kiểm alignment, conflict, class-order regression, history, registry và cache guard. Dry run tạo mới `ml/artifacts/work/ait-cache-v1-txt/`. Estimator và preprocessor fit bị chặn bằng tripwire. Chỉ chạy pilot khi hai policy ready và so khớp byte cache, số hàng và plan với V1.

| Bước | Giây | High-water MiB |
| --- | --- | --- |
| Build cache với verify SHA | 552.257851 | 279.0 |
| Support/sampling dry run | 12.254100 | 318.9 |

Wall toàn lệnh dry run **9:27.36**. RAM khả dụng ở đầu build 3866 MiB. Runtime một process, thread tính toán giới hạn một. Dữ liệu gốc và cache/artifact V1 cũ vẫn được giữ.

## History cap và feature contract

History cap V1 là 12.000 event mỗi observer/source. Feature tính trước insert. `history_capped` đếm số lần loại event cũ nhất khỏi deque 300s sau insert vì vượt cap, không đếm số key và không đếm riêng deque 60s. Cả hai rolling counts bão hòa ở 12.000. Distinct families và endpoint diversity được tính từ event còn giữ trong deque 300s, nên có thể thấp hơn giá trị của cửa sổ đầy đủ nếu các phần tử bị loại mang family hoặc endpoint duy nhất.

| Scenario | Canonical rows | prior_60s tại cap | prior_300s tại cap | Long cap evictions |
| --- | --- | --- | --- | --- |
| fox | 451,324 | 398,591 | 398,599 | 398,599 |
| harrison | 516,226 | 398,711 | 403,392 | 403,392 |
| russellmitchell | 32,209 | 0 | 0 | 0 |
| santos | 82,307 | 0 | 0 | 0 |
| shaw | 51,694 | 0 | 0 | 0 |
| wardbeck | 63,574 | 0 | 0 | 0 |
| wheeler | 535,144 | 407,277 | 407,283 | 407,283 |
| wilson | 560,115 | 414,897 | 414,899 | 414,899 |

Tổng 1.624.173 long-window evictions là hành vi giới hạn có chủ đích, không phải lỗi alignment. Giữ semantics V1 và version feature. Cùng `History.observe` dùng khi xây cache và inference. Timestamp bằng nhau giữ thứ tự quan sát. Late event không cập nhật state. Tất cả cache scenario đã khớp byte với V1, gồm history và cả năm feature sets. Chưa có bằng chứng xác nhận clock availability trên Wazuh live.

Không có blocker loader/dry run. [Kết quả retrain](AIT_BASE_AI_V1_RETRAIN_REPORT.md) · [Đối chiếu tái lập](AIT_BASE_AI_V1_REPRODUCIBILITY_REPORT.md).

"""Publish verified Enhanced Annotation results and run read-only raw shadow replay."""

from collections import Counter, defaultdict
import csv
from itertools import islice
import json
from time import perf_counter

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from threadpoolctl import threadpool_limits

from siem_ml import artifacts, enhanced
from siem_ml.preprocessing import Preprocessor
from train_enhanced_annotation import BUNDLES, DEST, FRESH, ORIGINAL, TAX, matrix
from diagnose_interval_v1 import OUT, REPO, art_svg, read, table, write
from evaluate_local_annotation import csv_rows, digest, raw_rows, require

DOMAINS = ("public_test", "local_test", "local_fresh")
ROC_COHORTS = (*DOMAINS, "public_validation", "local_validation")


def pct(v):
    return "—" if v is None else f"{v:.1%}"


def num(v):
    return "—" if v is None else f"{v:.3f}"


def e2e(bundle, output):
    paths = [
        REPO.parent / "datasets/raw/R102_scan_20261119T030144Z/alerts.json",
        REPO.parent / "datasets/raw/R204_brute_20261119T052618Z/alerts.json",
        REPO.parent / "datasets/local-adaptation/acquisitions" / FRESH / "alerts.jsonl",
    ]
    result = {}
    for src in paths:
        data = raw_rows(src)
        replay = enhanced.EnhancedReplay(bundle, src.parent.name)
        outputs, timings = [], []
        iterator = iter(data)
        before = perf_counter()
        while batch := list(islice(iterator, 128)):
            start = perf_counter()
            outputs.extend(replay.predict(batch))
            timings.append((perf_counter()-start)*1000)
        elapsed = perf_counter()-before
        require(all(a["id"] == b["alert_id"] and a["rule"]["level"] == b["wazuh_severity"]
                    for a,b in zip(data,outputs,strict=True)), "Shadow changed original metadata")
        with (output / (src.parent.name + ".shadow.jsonl")).open("x") as f:
            for row in outputs:
                f.write(json.dumps(row, allow_nan=False) + "\n")
        result[src.parent.name] = {"input": str(src), "input_sha256": digest(src), "rows": len(outputs),
            "accepted": sum(x["accepted"] for x in outputs), "replay_status": Counter(x["score_status"] for x in outputs),
            "predicted_behavior": Counter(x["predicted_behavior"] for x in outputs if x["accepted"]),
            "throughput_alert_s": len(outputs)/elapsed, "elapsed_ms_per_alert": elapsed*1000/len(outputs),
            "batch_p95_ms":float(np.percentile(timings,95))}
    return result


def source_probe(rows):
    results = {}
    for schema in ("full","semantic_ablation"):
        # A fixed linear probe asks if domain is recoverable with the behavior label held constant.
        cols = enhanced.contract(schema)
        train = [r for r in rows if r["split"] == "train" and r["label"] == "benign"]
        test = [r for r in rows if ((r["split"] == "test" and r["domain"] == "public") or r["split"] == "fresh")
                and r["label"] == "benign"]
        targets = lambda r: np.array([x["domain"] == "local" for x in r])
        y, expected = targets(train), targets(test)
        if min(len(set(y)), len(set(expected))) < 2:
            results[schema] = {"status":"both-domain benign support unavailable"}
            continue
        data = matrix(train, cols)
        prep = Preprocessor(cols,scale=True)
        prep.fit(data)
        probe = LogisticRegression(max_iter=1000,class_weight="balanced",random_state=260109)
        probe.fit(prep.transform(data),y)
        p = probe.predict_proba(prep.transform(matrix(test,cols)))[:,1]
        results[schema] = {"domain_auroc":float(roc_auc_score(expected,p)),
                           "train":Counter(r["domain"] for r in train),"holdout":Counter(r["domain"] for r in test)}
    return results


def confidence_diagnostics(prediction_file):
    groups = defaultdict(list)
    for row in csv_rows(prediction_file):
        if row["label"] != "__unresolved__":
            groups[row["model"],row["cohort"]].append(row)
    result = defaultdict(dict)
    for (model, cohort), rows in groups.items():
        mask = np.array([r["label"] == "__oot__" for r in rows])
        confidence = np.array([float(r["confidence"]) for r in rows])
        result[model][cohort] = {"IN_rows":int((~mask).sum()),"OOT_rows":int(mask.sum()),
            "OOT_AUROC_by_negative_max_probability":float(roc_auc_score(mask,-confidence)) if len(set(mask)) == 2 else None,
            "median_IN_confidence":float(np.median(confidence[~mask])) if (~mask).any() else None,
            "median_OOT_confidence":float(np.median(confidence[mask])) if mask.any() else None}
    return result


def pair_graph(name,title,note,rows):
    body = []
    for i,(label,left,right) in enumerate(rows):
        y = 133+i*65
        body.append(f'<text x="44" y="{y+23}" font-size="17">{label}</text>')
        for j,(value,fill) in enumerate(zip((left,right),("#235b87","#a34d31"),strict=True)):
            ypos = y+22*j
            if value is not None:
                body.append(f'<rect x="300" y="{ypos}" width="{650*value}" height="16" fill="{fill}"/>')
            body.append(f'<text x="966" y="{ypos+14}" font-size="14">{pct(value)}</text>')
    art_svg(DEST/name,title,note,body)


def charts(winner, metrics, split, shadow):
    selected = metrics[winner]
    frozen = metrics["frozen_annotation"]
    base = metrics["enhanced_rule_only"]
    pair_graph("frozen_vs_enhanced.svg","Bảo toàn lớp gốc trên cùng alert holdout",
               "Xanh Enhanced, nâu Frozen 002. Macro-F1 chỉ trên các lớp có support.",
               [(k,selected[k]["common_original"]["macro_f1_supported"], frozen[k]["common_original"]["macro_f1_supported"])
                for k in ("public_test","local_test")])
    pair_graph("per_class_recall.svg","Recall theo lớp",
               "Xanh public holdout, nâu local episode holdout. Ô trống biểu thị thiếu support.",
               [(k,selected["public_test"]["enhanced_taxonomy"]["per_class"][k]["recall"],
                 selected["local_test"]["enhanced_taxonomy"]["per_class"][k]["recall"]) for k in TAX])
    pair_graph("benign_and_oot.svg","Benign và OOT trên các holdout",
               "Xanh Enhanced winner, nâu Enhanced Rule-only.",
               [(f"{c} {k}",selected[c]["enhanced_taxonomy"][k],base[c]["enhanced_taxonomy"][k])
                for c in DOMAINS for k in ("benign_recall","OOT_rejection")])
    before = [sum(v.get(k,0) for domain,v in split["support"].items() if domain == "public/train") if k in ORIGINAL else 0 for k in TAX]
    after = [sum(v.get(k,0) for domain,v in split["support"].items() if domain.endswith("/train")) for k in TAX]
    all_max = max(after)
    body = []
    for i,(label,a,b) in enumerate(zip(TAX,before,after,strict=True)):
        y=132+i*62
        body.append(f'<text x="45" y="{y+22}" font-size="17">{label}</text>')
        body.append(f'<rect x="290" y="{y}" width="{660*a/all_max}" height="16" fill="#a34d31"/><text x="960" y="{y+14}">{a}</text>')
        body.append(f'<rect x="290" y="{y+20}" width="{660*b/all_max}" height="16" fill="#235b87"/><text x="960" y="{y+34}">{b}</text>')
    art_svg(DEST/"class_distribution.svg","Phân bố trước và sau mở rộng",
            "Nâu là public train mẫu trên 4 lớp gốc. Xanh là hợp train 6 lớp. Số liệu trước weighting.",body)
    cm=selected["local_test"]["enhanced_taxonomy"]["confusion"]
    names=list(cm)
    targets=list(next(iter(cm.values())))
    limit=max(v for row in cm.values() for v in row.values())
    body=[]
    for j,label in enumerate(targets):
        x=215+j*118
        body.append(f'<text x="{x}" y="128" font-size="11">{label}</text>')
    for i,label in enumerate(names):
        y=145+i*49
        body.append(f'<text x="43" y="{y+24}" font-size="14">{label}</text>')
        for j,pred in enumerate(targets):
            n=cm[label][pred]
            x=210+j*118
            op=.06+.65*n/(limit or 1)
            body.append(f'<rect x="{x}" y="{y}" width="108" height="42" fill="#3577a6" fill-opacity="{op}"/>')
            body.append(f'<text x="{x+48}" y="{y+25}" font-size="16">{n}</text>')
    art_svg(DEST/"confusion_matrix.svg","Confusion matrix local episode holdout",
            "Dòng là nhãn nguồn. Cột là dự đoán accepted hoặc abstain.",body)
    fastest=max(x["throughput_alert_s"] for x in shadow.values())
    body=[]
    for i,(run,row) in enumerate(shadow.items()):
        y=145+i*110
        v=row["throughput_alert_s"]
        body.extend([f'<text x="47" y="{y}" font-size="17">{run}</text>',
                     f'<rect x="47" y="{y+12}" width="{900*v/fastest}" height="26" fill="#235b87"/>',
                     f'<text x="965" y="{y+32}" font-size="16">{v:.0f}</text>',
                     f'<text x="47" y="{y+58}" font-size="14">Batch p95 {row["batch_p95_ms"]:.1f} ms</text>'])
    art_svg(DEST/"inference_performance.svg","Thông lượng shadow replay",
            "Đơn vị alert/giây sau khi nạp raw JSONL. Một worker trên Ubuntu VM.",body)


def documents(winner, metrics, configs, split, shadow, probes, confidence):
    selected = metrics[winner]
    settings = configs[winner]
    val = settings["validation_selection"]
    public = selected["public_test"]["enhanced_taxonomy"]
    local = selected["local_test"]["enhanced_taxonomy"]
    local_roc = confidence[winner]["local_test"]["OOT_AUROC_by_negative_max_probability"]
    public_roc = confidence[winner]["public_test"]["OOT_AUROC_by_negative_max_probability"]

    def delta(scope, model):
        left = metrics[model][scope]["common_original"]["macro_f1_supported"]
        right = metrics["frozen_annotation"][scope]["common_original"]["macro_f1_supported"]
        return f"{100*(left-right):+.1f} điểm phần trăm" if left is not None and right is not None else "chưa đủ mẫu"

    def class_result(scope, label):
        cls = selected[scope]["enhanced_taxonomy"]["per_class"][label]
        return f"{cls['correct']}/{cls['support']} ({pct(cls['recall'])})" if cls["support"] else "0 mẫu"

    rows = []
    for name, cohorts in metrics.items():
        for scope in DOMAINS:
            item = cohorts[scope]
            score = item["enhanced_taxonomy"] or {}
            rows.append(f"| {name} | {scope} | {pct(item['common_original']['macro_f1_supported'])} | "
                        f"{pct(score.get('macro_f1_supported'))} | {pct(score.get('benign_recall'))} | "
                        f"{pct(item['OOT_rejection'])} | {pct(score.get('open_set_accuracy'))} |")
    lines = [
        "# Enhanced Base AI V1 Annotation", "",
        f"Validation chọn **{winner}** sau năm nhánh fit đối chứng, temperature **{settings['temperature']:.2f}**, "
        f"threshold **{settings['threshold']:.2f}**. Bundle winner và Rule-only đã xác minh SHA-256 và có reload khớp mọi xác suất tham chiếu. "
        "Shadow CLI đọc JSONL của Wazuh và giữ nguyên alert, severity và trạng thái cảnh báo gốc.", "",
        "## Dữ liệu, Ground Truth và episode", "",
        "- Giữ bốn lớp gốc. SSH brute force có source failed-auth gắn được peer, target và thời gian với episode đã xác minh. Các SSH failure thiếu liên kết vẫn ở OOT hoặc unresolved. "
        "Sáu public alert mang nhãn online_cracking là cảnh báo HTTP parser, giữ OOT và không gán SSH.",
        "- Benign chỉ dùng cho event có chứng cứ routine, gồm SSH/FIM/ICMP đã nối timeline và cập nhật cơ sở dữ liệu ClamAV có source body. "
        "Dấu nhãn trống không đủ kết luận benign. Ca sudo positive control giữ nhãn hành vi escalated_sudo_command và trạng thái benign trong vận hành trên trục riêng; đánh giá ưu tiên nhãn hành vi đã xác minh. [Đối chiếu hai trục](label_context.csv).",
        "- HTTP beaconing giữ OOT vì các run có chứng cứ chia sẻ công cụ, đích và lab, thiếu positive fresh độc lập.",
        f"- Public holdout tách scenario. Local holdout tách run/acquisition. Đã khóa manifest trước fit, loại "
        f"{len(split['local']['excluded_cross_split_occurrences'])} occurrence local giao source identity giữa split và "
        f"{split['cross_split_canonical_hashes_excluded']} canonical key giao nhau. "
        "Các run SSH là lần thực thi riêng trên cùng lab và cùng endpoint. Fit 03 là workload fresh theo acquisition cho V1 và dùng cùng Agent 001. "
        "Chưa có fresh attack-positive capture hoặc kiểm định chéo host.",
        "- Public được đánh giá trên mẫu phân tầng đã khóa. Phân bố public sample không đại diện alert incidence production. "
        "Nhãn local vẫn provisional. [Ground Truth và provenance](ground_truth_enhanced.csv) · [Split manifest](split_manifest.json).", "",
        "## Holdout", "",
        "Các nhánh dùng cùng tập validation để chọn temperature và threshold, cùng holdout để so sánh. Hai nhánh single-domain chỉ khác nguồn fit. "
        "Lớp vắng trong train có xác suất 0 và vẫn được giữ khi tính holdout. Frozen so sánh trên đúng bốn lớp gốc và những alert giống nhau. "
        "Macro-F1 tính trên lớp có support. Open-set accuracy tính phân lớp đúng IN hoặc abstain OOT.", "",
        "| Model | Holdout | Macro-F1 gốc | Macro-F1 Enhanced | Benign recall | OOT rejection | Open-set accuracy |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |", *rows, "",
        f"Macro-F1 bốn lớp gốc của winner đổi **{delta('public_test',winner)}** trên public so với frozen và **{delta('local_test',winner)}** trên local. "
        f"Public-only đổi {delta('public_test','public_only')} trên public so với frozen. "
        "Bảng recall dưới cho phép kiểm tra riêng từng lớp và tác động thêm dữ liệu local.", "",
        "| Lớp | Public winner | Local winner | Fresh winner | Public-only recall public | Frozen recall public |",
        "| --- | --- | --- | --- | ---: | ---: |"]
    for k in TAX:
        pc = metrics["public_only"]["public_test"]["enhanced_taxonomy"]["per_class"][k]["recall"]
        fc = metrics["frozen_annotation"]["public_test"]["common_original"]["per_class"].get(k,{}).get("recall")
        lines.append(f"| {k} | {class_result('public_test',k)} | {class_result('local_test',k)} | "
                     f"{class_result('local_fresh',k)} | {pct(pc)} | {pct(fc)} |")
    lines += ["", "## Shortcut, calibration và rejection", "",
        "- Ablation bỏ Rule ID, rule group/severity, signature ID/severity, source/decoder, tuple flags, port bucket và app protocol. "
        "Giữ ngữ nghĩa SSH, sudo, HTTP method/status, file changes, AV update, DNS, quan sát transport thô và history 60/300 giây. "
        "History chỉ đọc prefix, reset theo capture. Những đặc trưng còn lại có thể gián tiếp tiết lộ domain.",
        f"- Probe logistic đo khả năng nhận diện domain trong riêng lớp benign. AUROC full **{num(probes['full'].get('domain_auroc'))}**, "
        f"ablation **{num(probes['semantic_ablation'].get('domain_auroc'))}**. Benign public chủ yếu là cập nhật AV; benign local có SSH/FIM. "
        "Probe còn phản ánh khác biệt hành vi, nên chưa chứng minh bất biến theo môi trường.",
        f"- NLL IN validation trung bình theo domain là {num(val['before_balanced_domain_NLL'])} trước và {num(val['after_balanced_domain_NLL'])} sau scaling. "
        f"ECE public holdout trước/sau {num(public['uncalibrated_IN']['ece_10_bins'])}/{num(public['calibration']['ece_10_bins'])}; "
        f"local holdout {num(local['uncalibrated_IN']['ece_10_bins'])}/{num(local['calibration']['ece_10_bins'])}.",
        f"- AUROC tách OOT bằng âm của max confidence là {num(public_roc)} public và {num(local_roc)} local. "
        "Ngưỡng confidence cho một điểm vận hành. Các kết quả giữ nguyên trường hợp OOT bị nhận nhầm.",
        "", "## Tích hợp", "",
        "Chạy shadow qua module siem_ml.enhanced. Ba capture Wazuh thật đã được replay và đối chiếu từng alert ID và severity gốc. "
        "Bundle experimental chưa được promote. Kết quả benign là enrichment và không ẩn alert. Không thay đổi pipeline V2.",
        "", "[Metrics](evaluation_metrics.json) · [So sánh](evaluation_summary.csv) · [Per-class](per_class_metrics.csv) · "
        "[Calibration và OOT](confidence_diagnostics.json) · [Shadow](shadow_metrics.json) · [Confusion](confusion_matrix.svg)", ""]
    (DEST/"ENHANCED_V1_REPORT.md").write_text("\n".join(lines))
    fence=chr(96)*3
    demo = ["# Demo Enhanced V1 Annotation", "", "Dùng tài khoản Windows host gọi Ubuntu VM qua SSH. Các ví dụ chỉ replay capture niêm phong.", "",
            fence+"powershell", "ssh vanh@192.168.92.143", fence, "", fence+"bash",
            "cd /home/vanh/SIEM/soc-detection-lab",
            "export PYTHONPATH=ml/src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1",
            f"bundle=ml/artifacts/ait-base-ai-v1/annotation-enhanced-001/{winner}",
            'demo_out=$(mktemp -d /tmp/enhanced-v1-demo.XXXXXXXX)',
            "for input in ../datasets/raw/R102_scan_20261119T030144Z/alerts.json \\",
            "  ../datasets/raw/R204_brute_20261119T052618Z/alerts.json \\",
            f"  ../datasets/local-adaptation/acquisitions/{FRESH}/alerts.jsonl",
            "do",
            '  episode=$(basename "$(dirname "$input")")',
            '  .venv/bin/python -B -m siem_ml.enhanced "$bundle" --trust-local-artifact --input "$input" --out "$demo_out/$episode.jsonl"',
            '  jq -r \'[.wazuh_severity,.predicted_behavior,.score_status] | @tsv\' "$demo_out/$episode.jsonl" | sort | uniq -c',
            "done", fence, "",
            "Service scan và SSH dùng capture đã có. Fit 03 minh họa workload benign mới đối với V1. "
            "Trình bày nhãn đã có bằng chứng, cùng các abstain và các dự đoán sai trong output.", "",
            "| Capture | Alert | Accepted | Nhãn accepted |", "| --- | ---: | ---: | --- |"]
    for k,d in shadow.items():
        demo.append(f"| {k} | {d['rows']} | {d['accepted']} | {', '.join(f'{n}: {v}' for n,v in d['predicted_behavior'].items()) or 'Không có'} |")
    (DEST/"ENHANCED_V1_DEMO_GUIDE.md").write_text("\n".join((*demo,"")))
    slides = ["# Nội dung slide Enhanced V1 Annotation", "",
              "1. Sáu lớp. Hai lớp mới có provenance là SSH brute force và benign. HTTP beaconing giữ OOT.",
              f"2. Đối chứng Public-only, Local-only, Hybrid, ablation và Rule-only dùng chung holdout. Validation chọn {winner}.",
              f"3. Macro-F1 lớp gốc public đổi {delta('public_test',winner)} so với Frozen 002. "
              f"Local SSH {class_result('local_test','ssh_brute_force')}. Fit 03 benign {class_result('local_fresh','benign')}.",
              f"4. Local OOT rejection {pct(local['OOT_rejection'])}, open-set accuracy {pct(local['open_set_accuracy'])}, "
              f"AUROC confidence OOT {num(local_roc)}. Ghi rõ phạm vi một lab.",
              "5. Demo bằng shadow JSONL giữ nguyên severity gốc, xem score và abstain.",
              "", "[Phân bố lớp](class_distribution.svg) · [Recall](per_class_recall.svg) · [So sánh](frozen_vs_enhanced.svg) · "
              "[Benign/OOT](benign_and_oot.svg) · [Confusion](confusion_matrix.svg) · [Thông lượng](inference_performance.svg)", ""]
    (DEST/"ENHANCED_V1_SLIDE_CONTENT.md").write_text("\n".join(slides))
    transfer = ["# Enhanced V1 Annotation · Context transfer", "",
                f"Winner: ml/artifacts/ait-base-ai-v1/annotation-enhanced-001/{winner}. Baseline cùng taxonomy ở enhanced_rule_only. "
                "Gọi python -m siem_ml.enhanced để đăng ký semantic schema trước khi load.",
                "", "Lock dataset_lock.json ghim split, projection và label inventory. "
                "Tái lập bằng ml/reports/tools/train_enhanced_annotation.py freeze --output DIR, sau đó train --output DIR --bundles DIR_BUNDLE. "
                "Đặt PYTHONPATH=ml/src cùng các biến thread bằng 1 và chọn hai thư mục mới.",
                "", "Thiếu positive fresh cho SSH/service, positive local cho dirb/wpscan và proof cross-host. "
                "Cần Ground Truth và episode độc lập trước admission thêm lớp. V2 giữ vai trò riêng.",
                "", "[Demo](ENHANCED_V1_DEMO_GUIDE.md) · [Báo cáo](ENHANCED_V1_REPORT.md) · [Checksums](SHA256SUMS)", ""]
    (DEST/"ENHANCED_V1_CONTEXT_TRANSFER.md").write_text("\n".join(transfer))


def main():
    results=read(DEST/"evaluation_metrics.json")
    winner=results["selection"]
    with threadpool_limits(limits=1):
        bundle=artifacts.load(BUNDLES/winner,trusted=True)
        metrics=results["metrics"]
        shadow=e2e(bundle,DEST)
        confidence=confidence_diagnostics(DEST/"holdout_predictions.csv")
        probe=source_probe(raw_rows(DEST/"locked_features.jsonl"))
    prior = OUT/"annotation-local-ground-truth-20261209"/"ground_truth_annotation.csv"
    context = {r["alert_id"]: r["operational_context"] for r in csv_rows(prior)}
    context_rows = []
    for r in csv_rows(DEST/"ground_truth_enhanced.csv"):
        operational = context.get(r["id"], "") if r["domain"] == "local" else ""
        if r["label"] == "ssh_brute_force":
            operational = "authorized historical offensive-security exercise"
        if not operational and r["label"] == "benign":
            operational = "source-corroborated routine activity"
        context_rows.append({"domain":r["domain"], "run":r["run"], "line":r["line"], "alert_id":r["id"],
                             "behavior_or_routine_class":r["label"], "operational_context":operational or "not verified",
                             "refs":r["refs"]})
    table(DEST/"label_context.csv", context_rows)
    write(DEST/"shadow_metrics.json",shadow)
    write(DEST/"confidence_diagnostics.json",{"separation":confidence,"benign_only_domain_probe":probe})
    split=read(DEST/"split_manifest.json")
    charts(winner,metrics,split,shadow)
    documents(winner,metrics,results["configuration"],split,shadow,probe,confidence)
    with (DEST/"SHA256SUMS").open("x") as f:
        for p in sorted(DEST.iterdir()):
            if p.name != "SHA256SUMS":
                f.write(f"{digest(p)}  {p.name}\n")


if __name__ == "__main__":
    main()

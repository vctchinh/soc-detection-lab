"""Score one new, sealed web fixture episode with frozen V1 Interval only."""

import argparse
from collections import Counter
import csv
import json
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from threadpoolctl import threadpool_limits

from diagnose_interval_v1 import ART, OUT, read, require, table, write
from evaluate_retrospective_v1 import metrics, digest
from interval_web_fixture import ROOT, lc, scratch, verify_requests, index_eve, label as label_http
from siem_ml.artifacts import load
from siem_ml.prediction import Predictor


def evaluate(episode, output):
    name=scratch(episode).name
    source=ROOT/"acquisitions"/name
    meta,stats,_=lc.validate_published(source)
    evidence=ROOT/"manifests"/f"{name}.evidence"
    receipt=read(evidence/"receipt.json")
    require(meta["acquisition_id"]==receipt["episode_id"]==name and
            digest(source/"SHA256SUMS")==receipt["manager_manifest_sha256"],"receipt not bound to this acquisition")
    expected={"execution.json","fixture-http.jsonl","eve-fixture.jsonl","ground_truth.csv"}
    require(set(receipt["files_sha256"])==expected and
            all(digest(evidence/file)==value for file,value in receipt["files_sha256"].items()),"fixture evidence checksum mismatch")
    execution=read(evidence/"execution.json")
    require(lc.checksum(lc.json_bytes(execution))==receipt["execution_sha256"],
            "execution evidence is not bound to the receipt")
    if output.exists():
        listed=read(output/"checksums.json")
        require(all(digest(output/name)==sha for name,sha in listed.items()),"existing evaluation files changed")
        summary=read(output/"metrics.json")
        require(summary["receipt_sha256"]==digest(evidence/"receipt.json"),"existing evaluation uses another receipt")
        return summary
    with (source/"alerts.jsonl").open("rb") as f:
        alerts=[lc.alert(raw)[0] for raw in f]
    with (evidence/"ground_truth.csv").open() as f:
        sealed=list(csv.DictReader(f))
    require(len(alerts)==len(sealed)==receipt["alert_count"]==meta["event_count"],"alert/ground truth count mismatch")
    actual_sealed=Counter(r["label_status"] for r in sealed)
    require(actual_sealed==Counter({k:n for k,n in receipt["labels"].items() if n>0}),"sealed labels disagree with receipt")
    require(receipt["collection_gaps"]==stats["gap_count"],"receipt gap count mismatch")
    with (evidence/"fixture-http.jsonl").open("rb") as f:
        access=[lc.decode(line) for line in f]
    proof=verify_requests(execution,access)
    require(len(access)==receipt["observed_fixture_requests"] and len(proof)==receipt["correlated_fixture_requests"],
            "fixture witness counts disagree with receipt")
    eve={}
    with (evidence/"eve-fixture.jsonl").open("rb") as f:
        for i,line in enumerate(f,1):
            index_eve(eve,i,lc.decode(line))
    truth=[]
    for i,(a,original) in enumerate(zip(alerts,sealed,strict=True),1):
        require(int(original["manager_line"])==i and original["alert_id"]==a["id"],"sealed row and Manager alert disagree")
        status,label,fixture,client,raw,http=label_http(a,eve,proof)
        truth.append(original|{"sealed_label_status":original["label_status"],"label_status":status,
                     "ground_truth_label":label,"fixture_line":fixture,"request_line":client,
                     "eve_lines":",".join(map(str,raw)),"eve_http_lines":",".join(map(str,http)),
                     "review_status":"corrected_source_adjudication_pending_operator_review"})
    select=read(ART/"selection.json")
    require(select["winner"]=="rule_aware","unexpected frozen Interval winner")
    output.parent.mkdir(parents=True,exist_ok=True)
    summary={"episode_id":name,"receipt_sha256":digest(evidence/"receipt.json"),"manager_alerts":len(alerts),
             "correlated_fixture_requests":receipt["correlated_fixture_requests"],"eve_time_bracketed":receipt["eve_time_bracketed"],
             "collection_gaps":receipt["collection_gaps"],"collection_stats":{k:stats[k] for k in (
                 "gap_count","invalid_count","duplicate_count")},"frozen_threshold":.8,
             "sealed_labels":receipt["labels"],"verified_source_labels":dict(Counter(r["label_status"] for r in truth)),"models":{}}
    with TemporaryDirectory(dir=output.parent) as tmp, threadpool_limits(limits=1):
        stage=Path(tmp)/"results"
        stage.mkdir()
        if truth:
            table(stage/"ground_truth_source_review.csv",truth)
        for variant in ("rule_aware","rule_only"):
            directory=ART/variant
            require(digest(directory/"SHA256.json")==select["bundle_manifest_sha256"][variant],"model is not pinned")
            bundle=load(directory,trusted=True)
            metadata=bundle[3]
            require(metadata["target_kind"]=="interval" and metadata["confidence_threshold"]==.8,"model threshold or target mismatch")
            predictor=Predictor(bundle,name)
            predictions=[]
            for i in range(0,len(alerts),128):
                for r in predictor.predict(alerts[i:i+128]):
                    predictions.append(r)
            records=[]
            for n,(a,label,r) in enumerate(zip(alerts,truth,predictions,strict=True),1):
                require(int(label["manager_line"])==n and label["alert_id"]==a["id"],"ground truth and Manager line disagree")
                probs=r["class_scores"] or {}
                records.append(label|{"processed":bool(probs),"prediction":r["predicted_phase_group"] or "__abstain__",
                                      "top_1":max(probs,key=probs.get) if probs else "",
                                      "confidence":max(probs.values()) if probs else None,
                                      **{f"p_{c}":probs.get(c) for c in metadata["taxonomy"]}})
            report=metrics(records,metadata["taxonomy"])
            if not report["closed"]["support"]:
                report["closed"]["macro_f1_full_taxonomy"]=None
            web=[r for r in records if r["ground_truth_label"]=="web_recon" and r["label_status"]=="verified_in_taxonomy"]
            raw_correct=sum(r["top_1"]=="web_recon" for r in web)
            accepted_correct=sum(r["prediction"]=="web_recon" for r in web)
            confidence=[r["confidence"] for r in web if r["confidence"] is not None]
            true_probs=[r["p_web_recon"] for r in web if r["p_web_recon"] is not None]
            report["web_recon"]={"support":len(web),"top1_correct":raw_correct,"accepted_correct":accepted_correct,
                "top1_recall":raw_correct/len(web) if web else None,
                "accepted_recall":accepted_correct/len(web) if web else None,
                "top1_confidence_min_median_max":[min(confidence),median(confidence),max(confidence)] if confidence else None,
                "p_web_recon_min_median_max":[min(true_probs),median(true_probs),max(true_probs)] if true_probs else None}
            summary["models"][variant]=report
            if records:
                table(stage/f"predictions_{variant}.csv",records)
            else:
                (stage/f"predictions_{variant}.csv").write_text(
                    "alert_id,manager_line,label_status,ground_truth_label,processed,prediction,top_1,confidence\n")
            table(stage/f"confusion_{variant}.csv",[{"truth":key}|row for key,row in report["confusion_open"].items()])
        write(stage/"metrics.json",summary)
        write(stage/"checksums.json",{p.name:digest(p) for p in stage.iterdir()})
        stage.rename(output)
    return summary


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("episode")
    args=cli.parse_args()
    name=lc.name_token(args.episode)
    target=OUT/"web-fixture"/name
    result=evaluate(name,target)
    print(json.dumps({"output":str(target),"episode_id":name,"manager_alerts":result["manager_alerts"],
                      "correlated_fixture_requests":result["correlated_fixture_requests"],
                      "web_recon_labeled":result["models"]["rule_aware"]["closed"]["support"],
                      "execution_evidence":"sealed"}))


if __name__=="__main__":
    main()

"""Replay frozen V1 Interval against pinned historical and previously captured fresh evidence."""

import argparse
from collections import Counter, defaultdict
import csv
import json
from itertools import islice
from pathlib import Path
from time import perf_counter_ns

import numpy as np
from threadpoolctl import threadpool_limits

from diagnose_interval_v1 import ART, CACHE, PUBLIC, REPO, RAW, TRUTH, art_svg, require, read, table, write
from evaluate_fresh_v1 import capture, EVIDENCE, EVE, EARLY_FRESH, NATIVE
from evaluate_retrospective_v1 import metrics, STATUS, digest
from siem_ml.artifacts import load
from siem_ml.datasets import Cache
from siem_ml.evaluation import aligned_scores
from siem_ml.alerts import adapt
from siem_ml.features import extract
from siem_ml.prediction import Predictor
from siem_ml.splitting import Taxonomy

FRESH = REPO / "ml/reports/generated/local-eval-20261207"
IN = STATUS[0]


def sealed_demo(episode, review, taxonomy):
    from collect_interval_demo import lc, DATASET
    eid=lc.name_token(episode)
    root=Path(DATASET)
    source=root/"acquisitions"/eid
    meta,_,_=lc.validate_published(source)
    evidence=root/"manifests"/f"{eid}.evidence"
    receipt=read(evidence/"receipt.json")
    manifest_sha=digest(source/"SHA256SUMS")
    require(meta["declaration"]["role"]=="evaluation" and receipt["episode_id"]==eid and
            receipt["manager_manifest_sha256"]==manifest_sha,"unbound demo acquisition")
    files={"execution-manifest.json","eve-lab-window.jsonl","ground_truth_candidates.csv"}
    require(set(receipt["files_sha256"])==files and all(digest(evidence/k)==v for k,v in receipt["files_sha256"].items()),
            "demo evidence checksum mismatch")
    decisions={}
    if review:
        with review.open() as f:
            for row in csv.DictReader(f):
                i=int(row["manager_line"])
                s=row["label_status"]
                label=row["ground_truth_label"]
                require(i not in decisions and row["episode_id"]==eid and row["manifest_sha256"]==manifest_sha
                        and row["reviewer"].strip() and row["evidence_reference"].strip() and s in STATUS
                        and (label in taxonomy if s==IN else not label),"invalid or unbound demo review row")
                decisions[i]=row
    with (source/"alerts.jsonl").open("rb") as stream:
        records=[json.loads(raw) for raw in stream]
    require(set(decisions)<=set(range(1,len(records)+1)),"demo review includes unknown line")
    truth={}
    for i,r in enumerate(records,1):
        choice=decisions.get(i)
        require(choice is None or choice["alert_id"]==r["id"],"demo review and alert ID differ")
        truth[eid,i]={"alert_id":r["id"],"run_id":eid,"arrival_seq":i,
            "ground_truth_label":choice["ground_truth_label"] if choice else "",
            "label_status":choice["label_status"] if choice else "ambiguous","observed_event":"operator reviewed" if choice else "unresolved",
            "evidence_reference":choice["evidence_reference"] if choice else str(evidence/"ground_truth_candidates.csv"),
            "actor_review":choice["reviewer"] if choice else "pending_operator_review"}
    return records,truth,{"episode_id":eid,"manager_manifest_sha256":manifest_sha,"receipt_sha256":digest(evidence/"receipt.json"),
                          "review_sha256":digest(review) if review else None}


def fresh():
    pin=read(FRESH/"truth_freeze.json")
    require(digest(FRESH/"event_truth.csv")==pin["truth_sha256"]["event_truth.csv"],"fresh ground truth checksum mismatch")
    sources={"BEN-01":EARLY_FRESH,NATIVE:EVIDENCE/NATIVE/"alerts.json", EVE:EVIDENCE/EVE/"alerts.json"}
    native,_=capture(EVIDENCE/NATIVE,NATIVE)
    warm,_=capture(EVIDENCE/EVE,EVE)
    require(digest(sources[NATIVE])==pin["native_capture"]["sha256"] and digest(sources[EVE])==pin["warm_capture"]["sha256"]
            and digest(sources["BEN-01"])==pin["ben01_capture_sha256"],"fresh source mismatch")
    journal=EVIDENCE/"BEN-NATIVE-01/sudo-journal.txt"
    sensor=EVIDENCE/"BEN-EVE-WARM-01/eve.json"
    require(digest(journal)==pin["saved_sudo_journal_sha256"] and digest(sensor)==pin["saved_eve_sha256"],"fresh evidence mismatch")
    records={"BEN-01":[json.loads(line) for line in EARLY_FRESH.read_bytes().splitlines()],NATIVE:native,EVE:warm}
    truth={}
    with (FRESH/"event_truth.csv").open() as f:
        for item in csv.DictReader(f):
            run=item["run"]
            if run not in records:
                continue
            line=int(item["seq"])
            require(records[run][line-1]["id"]==item["wazuh_id"],"fresh truth mismatch")
            truth[run,line]={"alert_id":item["wazuh_id"],"run_id":run,"arrival_seq":line,
               "ground_truth_label":"","label_status":"benign" if item["interval_phase"]=="BENIGN" else "ambiguous",
               "observed_event":item["observed_event"],"evidence_reference":item["evidence"],
               "actor_review":"archived operator case or unresolved background"}
    return records,truth,{"captures":{str(path):digest(path) for path in sources.values()},
                          "saved_source_eve_sha256":digest(sensor),"saved_source_journal_sha256":digest(journal),
                          "previously_seen":True,"new_capture_executed":False}


def historical():
    pin=read(TRUTH/"ground_truth_lock.json")
    for name,sha in pin["files"].items():
        require(digest(TRUTH/name)==sha,"historical ground truth checksum mismatch")
    packet=read(TRUTH/"ground_truth_evidence.json")
    inputs={}
    for run in packet["runs"]:
        run_id=run["id"]
        path=RAW/run_id/"alerts.json"
        require(digest(path)==packet["raw_source_sha256"][f"../datasets/raw/{run_id}/alerts.json"],"historical capture mismatch")
        inputs[run_id]=[json.loads(x) for x in path.read_bytes().splitlines()]
    with (TRUTH/"ground_truth_interval.csv").open() as f:
        items={(r["run_id"],int(r["arrival_seq"])):r for r in csv.DictReader(f)}
    return inputs,items,{"ground_truth_lock_sha256":digest(TRUTH/"ground_truth_lock.json")}


def public(winner,out):
    model,prep,contract,meta=winner
    folder=ART/"rule_aware"
    split=read(folder/"split_manifest.json")
    require(digest(CACHE/"manifest.json")==split["cache_manifest_sha256"],"unverified public cache")
    cache=Cache(CACHE)
    require(cache.info["sha256"]==split["cache_sha256"],"public source cache mismatch")
    classes=meta["taxonomy"]
    tax=Taxonomy(cache,"interval",meta["label_policy"],class_order=classes)
    summary=[]
    for role,full in (("validation",read(folder/"metrics.json")["validation"]["full"]),("test",read(ART/"test.json")["test"]["full"])):
        confusion=np.zeros((len(classes),len(classes)),dtype=np.int64)
        accepted=np.zeros_like(confusion)
        for bed in split["partitions"][role]:
            source=cache.rows(bed)
            for i in range(0,len(source),8192):
                slice_=source[i:i+8192]
                y=tax.labels(slice_)
                known=y>=0
                if known.any():
                    p=aligned_scores(model,prep.transform(cache.columns(slice_[known],contract)),len(classes))
                    pred=p.argmax(axis=1)
                    keep=p.max(axis=1)>=.80
                    np.add.at(confusion,(y[known],pred),1)
                    np.add.at(accepted,(y[known][keep],pred[keep]),1)
        require(confusion.tolist()==full["confusion_matrix"] and np.isclose(accepted.sum()/confusion.sum(),full["coverage"]),
                "public frozen evaluation parity failed")
        for i,c in enumerate(classes):
            m=full["per_class"][c]
            n=m["support"]
            summary.append({"split":role,"class":c,"support":n,"top1_correct":int(confusion[i,i]),
                "top1_accuracy_given_true_class":m["recall"],"overall_top1_accuracy":full["accuracy"],
                "precision":m["precision"],"recall":m["recall"],"f1":m["f1"],
                "accepted_true_positive":int(accepted[i,i]),"accepted_true_class_rows":int(accepted[i].sum()),
                "accepted_recall_all_true_rows":float(accepted[i,i]/n),
                "accepted_only_recall":float(accepted[i,i]/accepted[i].sum()) if accepted[i].sum() else None,
                "overall_macro_f1":full["macro_f1"]})
    table(out/"V1_INTERVAL_CLASS_STRENGTHS.csv",summary)
    picks={}
    for bed in split["partitions"]["train"]:
        source=cache.rows(bed)
        y=tax.labels(source)
        for i,c in enumerate(classes):
            pool=source[y==i]
            if len(pool):
                record=pool[int(np.argmin(pool["ordinal"]))]
                ordinal=int(record["ordinal"])
                if c not in picks or ordinal<picks[c][0]:
                    picks[c]=(ordinal,bed,record)
    refs=defaultdict(dict)
    for c,(ordinal,bed,record) in picks.items():
        refs[bed][ordinal]=(c,record)
    examples=[]
    for bed,target in refs.items():
        path=PUBLIC/"ait_ads"/f"{bed}_wazuh.json"
        with path.open("rb") as f:
            for seq,line in enumerate(islice(f,max(target)),1):
                if seq not in target:
                    continue
                c,data=target[seq]
                row=json.loads(line)
                canonical=adapt(row,domain="ait",partition=bed,ordinal=seq)
                require(canonical.dedup_key==data["key"].tobytes(),"public evidence identity mismatch")
                extracted=extract(canonical,None,contract.columns)
                expected=tuple(cache.vocab[k][data[k]] if k in cache.vocab else data[k].item() for k in contract.columns)
                require(extracted==expected,"representative projection differs from pinned cache")
                examples.append({"class":c,"testbed":bed,"raw_path":str(path),"raw_ordinal":seq,
                    "raw_line_sha256":__import__("hashlib").sha256(line).hexdigest(),
                    "label_scope":"AIT temporal episode; source event may be a co-traveller",
                    "episode_raw_phase":cache.info["episodes"][str(int(data["episode"]))]["attack"],
                    "source":canonical.source,"decoder":canonical.decoder,"rule_id":row["rule"]["id"],
                    "feature_witness":dict(zip(contract.columns,extracted,strict=True))})
    require(len(examples)==6,"missing representative raw alert")
    write(out/"public_representative_evidence.json",{"examples":examples,"cache_manifest_sha256":split["cache_manifest_sha256"]})


def local(out,bundles,historical_data,fresh_data):
    old_raw,old_truth,old_pin=historical_data
    fr_raw,fr_truth,fr_pin=fresh_data
    require({r["alert_id"] for r in old_truth.values()}.isdisjoint(r["alert_id"] for r in fr_truth.values()),"fresh/historical overlap")
    ids=set()
    for inputs,truth in ((old_raw,old_truth),(fr_raw,fr_truth)):
        for run,records in inputs.items():
            for line,record in enumerate(records,1):
                require(record["id"]==truth[run,line]["alert_id"] and record["id"] not in ids,"cohort identity conflict")
                ids.add(record["id"])
    table(out/"ground_truth_fresh.csv",list(fr_truth.values()))
    write(out/"ground_truth_demo_evidence.json",{"historical":old_pin,"fresh_archival":fr_pin,"counts":{"historical":len(old_truth),"fresh":len(fr_truth)}})
    summary=[]
    full={}
    predictions=[]
    for name,bundle in bundles.items():
        flags={}
        fresh_scope="fresh_with_demo" if fr_pin.get("new_capture_executed") else "fresh_archival"
        for cohort,inputs,truth in (("historical",old_raw,old_truth),(fresh_scope,fr_raw,fr_truth)):
            measured=[]
            result=[]
            ticks=0
            for run,records in inputs.items():
                predictor=Predictor(bundle,run)
                started=perf_counter_ns()
                predicted=predictor.predict(records)
                elapsed=perf_counter_ns()-started
                ticks+=elapsed
                if records:
                    measured.append(elapsed/len(records)/1e6)
                for seq,r in enumerate(predicted,1):
                    p=r["class_scores"]
                    item={k:truth[run,seq][k] for k in ("alert_id","run_id","ground_truth_label","label_status")}
                    result.append(item|{"processed":p is not None,"prediction":r["predicted_phase_group"] or "__abstain__",
                        "top1":max(p,key=p.get) if p else None,"model":name,"cohort":cohort})
            predictions.extend(result)
            flags[cohort]=(result,ticks,measured)
        left,right=flags.values()
        flags["combined"]=(left[0]+right[0],left[1]+right[1],left[2]+right[2])
        for cohort,(result,ticks,measured) in flags.items():
            m=metrics(result,bundle[3]["taxonomy"])
            closed=m["closed"]
            in_rows=[r for r in result if r["label_status"]==IN]
            macro=closed["macro_f1_observed_truth_classes"] if closed["support"] else None
            top=sum(r["top1"]==r["ground_truth_label"] for r in in_rows)/len(in_rows) if in_rows else None
            summary.append({"model":name,"cohort":cohort,"rows":len(result),"processed":m["processed"],
             "in_taxonomy_rows":len(in_rows),"accuracy_IN":closed["accuracy_abstentions_wrong"],
             "top1_accuracy_IN":top,"macro_f1_IN":macro,"accepted_coverage":m["accepted_coverage"],
             "open_set_accuracy":m["open_set"]["accuracy"],"strict_OOT_rejection":m["rejection"]["verified_out_of_taxonomy"]["ratio"],
             "benign_rejection":m["rejection"]["benign"]["ratio"],"inference_wall_ms":ticks/1e6,
             "inference_mean_ms_per_alert":ticks/1e6/len(result),"p95_per_run_amortized_ms":float(np.percentile(measured,95))})
            full[f"{name}/{cohort}"]=m|{"top1_accuracy_IN":top}
            table(out/f"confusion_{cohort}_{name}.csv",[{"truth":key}|cols for key,cols in m["confusion_open"].items()])
    table(out/"local_evaluation.csv",summary)
    table(out/"local_predictions.csv",predictions)
    write(out/"local_evaluation_metrics.json",full)
    body=[]
    for i,r in enumerate(summary):
        y=145+i*63
        a,b=r["accepted_coverage"],r["open_set_accuracy"]
        body.extend([f'<text x="55" y="{y+16}" font-size="15">{r["model"]} · {r["cohort"]}</text>',
          f'<rect x="330" y="{y}" width="{580*a}" height="15" fill="#225c97"/><text x="925" y="{y+13}">{a:.1%}</text>',
          f'<rect x="330" y="{y+22}" width="{580*b}" height="15" fill="#50795a"/><text x="925" y="{y+35}">{b:.1%}</text>'])
    art_svg(out/"local_results.svg","Interval V1 local evaluation",
            "Blue: accepted coverage on all rows. Green: accuracy on labeled open-set rows.",body)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--demo-episode")
    parser.add_argument("--review-csv",type=Path)
    args=parser.parse_args()
    require(not args.review_csv or args.demo_episode,"--review-csv requires --demo-episode")
    out=args.output
    out.mkdir(parents=True,exist_ok=False)
    selection=read(ART/"selection.json")
    require(selection["winner"]=="rule_aware","frozen winner changed")
    bundles={}
    for tag,c in (("winner","rule_aware"),("rule_only","rule_only")):
        require(digest(ART/c/"SHA256.json")==selection["bundle_manifest_sha256"][c],"bundle not pinned")
        bundles[tag]=load(ART/c,trusted=True)
        require(bundles[tag][3]["confidence_threshold"]==.80,"frozen threshold changed")
    with threadpool_limits(limits=1):
        public(bundles["winner"],out)
        inputs,truth,pin=fresh()
        if args.demo_episode:
            records,decisions,evidence=sealed_demo(args.demo_episode,args.review_csv,bundles["winner"][3]["taxonomy"])
            inputs[args.demo_episode]=records
            truth.update(decisions)
            pin.update(new_capture_executed=True,live_demo=evidence)
        local(out,bundles,historical(),(inputs,truth,pin))


if __name__=="__main__":
    main()

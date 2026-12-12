"""Expand V1 Interval evaluation using only finalized, read-only V2 acquisitions."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

import numpy as np
from threadpoolctl import threadpool_limits

from diagnose_interval_v1 import ART, RAW, REPO, art_svg, require, read, table, write
from evaluate_retrospective_v1 import metrics, sensor_key, STATUS, digest, ref
from evaluate_interval_demo import historical, fresh
from siem_ml.artifacts import load
from siem_ml.prediction import Predictor

sys.path[:0] = [str(REPO/"ml/v2/src"), str(REPO/"ml/v2/tools")]
from lab_workload_evidence import correlate, timeline_rows
from siem_priority import local_collection as lc
from siem_priority.ssh import parse_ssh

ROOT=REPO.parent/"datasets/local-adaptation"
PINS=REPO/"ml/outputs/base-ai-v2"
PILOT="pilot-20261209-080632-4b0e9664"
FIT01="host-fit-20261209-084056-948dddd7"
FIM={"554":("create","added"),"550":("modify","modified"),"553":("delete","deleted")}
SSH_COMMAND_TRANSPORT={"ssh","admin","monitor","fim","dns"}


def wire_key(data):
    flow, observed, sid, tx = sensor_key(data)
    if flow[3] in {"ICMP","ICMPV6","IPV6-ICMP"}:
        # Wrapper sometimes emits a numeric zero as a string for inapplicable ports.
        flow=(*flow[:4],"","")
        return flow,observed,sid,tx,str(data.get("icmp_type","")),str(data.get("icmp_code",""))
    return flow,observed,sid,tx


def network_key(record):
    data=lc.object_value(record.get("data"))
    if data.get("event_type")=="alert" and isinstance(data.get("alert"),dict):
        try:
            return wire_key(data)
        except (ValueError, TypeError, ArithmeticError, KeyError):
            return None
    return None


def keys(record, raw):
    manager=lc.object_value(record.get("manager")).get("name")
    agent=lc.object_value(record.get("agent"))
    eid=record.get("id")
    found={"physical_bytes":lc.checksum(raw.rstrip(b"\r\n"))}
    if manager and agent.get("id") and eid:
        found["manager_identity"]=(manager,agent["id"],eid)
    if (wire:=network_key(record)) is not None:
        found["eve_transaction_identity"]=wire
    else:
        ssh=parse_ssh(record)
        if ssh and ssh.message and ssh.message.clock and agent.get("name"):
            # Require timestamp, PID and exact normalized source message on the same named observer.
            at=lc.clock(record["timestamp"])
            clock=ssh.message.clock
            try:
                if "T" in clock:
                    ts=lc.clock(clock)
                else:
                    from datetime import datetime,timezone
                    nominal=datetime.strptime(f"{at.year} {clock}","%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
                    offsets=[nominal-timedelta(hours=h) for h in (0,7)
                             if -3<=(at-(nominal-timedelta(hours=h))).total_seconds()<=120]
                    ts=offsets[0] if len(offsets)==1 else None
            except ValueError:
                ts=None
            if ts is not None:
                found["native_source_occurrence"]=(agent["name"],ts,ssh.message.program,ssh.message.pid,
                                                    " ".join(ssh.message.body.split()))
    return found


def exact_window(acq,expected):
    if not expected:
        return {},{"reason":"no Manager network alert needs a raw EVE counterpart"}
    if acq==PILOT:
        previous=PINS/"network-domain-remediation-20261209/pilot_eve_forensics.json"
        evidence=read(previous)
        path=Path(evidence["source_path"])
        offsets=evidence["read_offsets"]
        inode=evidence["sampled_inode"]
        pinned=evidence["complete_sampled_lines_sha256"]
    elif acq==FIT01:
        previous=PINS/"host-fit-01-review-20261209/fit01-evidence.json"
        previous_data=read(previous)
        evidence=previous_data["network"]["origin_review"]["raw_eve"]
        path=Path(evidence["path"])
        offsets=evidence["byte_window"]
        inode=evidence["inode"]
        pinned=evidence["sha256_complete_lines"]
    else:
        return {},{"reason":"no pinned raw EVE segment found for this finalized acquisition"}
    pins=dict((name,sha) for sha,name in (line.split("  ",1) for line in (previous.parent/"SHA256SUMS").read_text().splitlines()))
    require(pins[previous.name]==digest(previous),"prior evidence artifact checksum mismatch")
    note={"source":str(path),"offsets":offsets,"sha256":pinned,"previous_evidence":ref(previous),
          "expected_manager_wire_keys":len(expected)}
    if not path.is_file() or path.stat().st_ino!=inode:
        return {},note|{"reason":"pinned EVE inode unavailable"}
    total=offsets[1]-offsets[0]
    require(0<total<=16*1024**2,"evidence read budget exceeded")
    sha=sha256()
    matches=defaultdict(list)
    with path.open("rb") as f:
        f.seek(offsets[0])
        while f.tell()<offsets[1]:
            offset=f.tell()
            raw=f.readline(offsets[1]-offset)
            if not raw.endswith(b"\n"):
                break
            sha.update(raw)
            if b'"event_type":"alert"' not in raw and b'"event_type": "alert"' not in raw:
                continue
            try:
                data=lc.decode(raw)
                key=wire_key(data)
                if key in expected:
                    matches[key].append((offset,data))
            except (ValueError, KeyError, ArithmeticError, TypeError):
                continue
    if sha.hexdigest()!=pinned:
        return {},note|{"reason":"pinned EVE segment changed; no source labels inferred"}
    return matches,note|{"verified":True,"distinct_exact_keys":len(matches),"exact_records":sum(map(len,matches.values()))}


def workload_evidence(path, manifest_sha):
    acq=path.name
    base=ROOT/"manifests"/f"{acq}.workload"
    prepared=ROOT/"prepared"/f"{acq}.workload"
    if not base.is_dir():
        return {},{},{"reason":"no source execution timeline available"}
    run,summary,receipt=(read(base/n) for n in ("run.json","run_status.json","receipt.json"))
    activity=(base/"activity.jsonl").read_bytes()
    frame={"run":run,"summary":summary,"timeline":activity.decode()}
    frame_sha=lc.checksum(lc.json_bytes(frame))
    require(receipt["acquisition_manifest_sha256"]==manifest_sha and receipt["frame_sha256"]==frame_sha and
            receipt["activity_timeline_sha256"]==lc.checksum(activity),"unbound workload evidence")
    require(run["acquisition_id"]==acq and summary["status"]=="completed","workload evidence not completed")
    result=read(prepared/"result.json")
    require(result["evidence_sha256"]==frame_sha,"correspondence does not describe this acquisition")
    for name,sha in result["report_sha256"].items():
        if name=="correspondence.json":
            require(digest(prepared/name)==sha,"correspondence integrity failure")
    pairs=timeline_rows(run,activity.decode())
    require(len(pairs)==len(run["plan"]["activities"]) and all(end for _,end in pairs),"incomplete source timeline")
    config=run["configuration"]
    links=correlate(path/"alerts.jsonl",pairs,config["client_ip"],config["destination"].split("@")[0])
    require(lc.decode(lc.json_bytes(links))==read(prepared/"correspondence.json"),"source correspondence replay mismatch")
    index=defaultdict(list)
    for i,entry in links["activities"].items():
        for match in entry["matches"]:
            index[match["alert_line"]].append((int(i),match))
    details={start["activity"]["id"]:(j,start,finish) for j,(start,finish) in enumerate(pairs)}
    return index,details,{"manifest_refs":[ref(base/n) for n in ("run.json","run_status.json","receipt.json","activity.jsonl")],
                          "correspondence":ref(prepared/"correspondence.json"),"frame_sha256":frame_sha,
                          "linked_unique_manager_alerts":links["linked_alerts"]}


def apt_evidence(acq,data,raw_eve):
    if acq!=FIT01 or len(raw_eve)!=1:
        return False
    own=lc.object_value(data.get("http"))
    other=lc.object_value(raw_eve[0][1].get("http"))
    fields=("hostname","url","http_user_agent","http_method")
    return (all(own.get(k)==other.get(k) for k in fields) and own.get("http_method")=="GET" and
            own.get("hostname") in {"vn.archive.ubuntu.com","security.ubuntu.com"} and
            str(own.get("url","")).startswith(("/ubuntu/dists/","/ubuntu/pool/")) and
            str(own.get("http_user_agent","")).startswith("Debian APT-HTTP/") and
            data.get("src_ip")=="192.168.92.143" and data.get("proto")=="TCP" and
            lc.clock("2026-12-09T09:30:32Z")<=lc.clock(data["timestamp"])<=lc.clock("2026-12-09T09:34:44Z"))


def classify(path,line,record,index,details,net_matches):
    body=lc.object_value(record.get("data"))
    raw_eve=net_matches.get(network_key(record),[])
    links=index.get(line,[])
    source=ref(path/"alerts.jsonl",line)
    refs=[source]
    refs += [f"/var/log/suricata/eve.json#byte={byte}" for byte,_ in raw_eve]
    reasons=[]
    for action_id,match in links:
        idx,start,finish=details[action_id]
        act=start["activity"]
        outcome=finish["outcome"]
        if outcome.get("status")!="ok" or outcome.get("exit_code")!=0:
            continue
        method=match["method"]
        if act["kind"] in SSH_COMMAND_TRANSPORT and method.startswith("ssh_"):
            ssh=parse_ssh(record)
            if ssh and (ssh.outcome=="success" or (ssh.session_action and method=="ssh_lifecycle_pid_window")):
                reasons.append("authorized_ssh_success" if ssh.outcome=="success" else "authorized_ssh_lifecycle")
        elif act["kind"]=="fim" and method=="fim_path_rule_and_window":
            stage=FIM.get(str(record["rule"]["id"]))
            info=lc.object_value(record.get("syscheck"))
            if stage and info.get("path")==outcome.get("path") and str(info.get("path","")).startswith("/opt/soc-lab/fim/") and (
                    info.get("event")==stage[1] and any(x["operation"]==stage[0] for x in outcome.get("fim_stages",[]))):
                reasons.append("scripted_fim_operation_in_authorized_lab_directory")
        elif act["kind"]=="icmp" and method=="suricata_endpoints_protocol_window" and len(raw_eve)==1 and (
                body.get("proto")=="ICMP" and str(body.get("icmp_type"))=="8" and
                body.get("src_ip")=="192.168.92.1" and body.get("dest_ip")==outcome.get("remote_ip")):
            reasons.append("scripted_icmp_echo_with_exact_raw_eve")
        refs.extend(ref(ROOT/"manifests"/f"{path.name}.workload"/"activity.jsonl",l) for l in (2*idx+1,2*idx+2))
    if reasons and len(set(reasons))==1:
        return "benign",reasons[0],refs
    if apt_evidence(path.name,body,raw_eve):
        refs.append(ref(PINS/"host-fit-01-review-20261209/fit01-evidence.json"))
        return "verified_out_of_taxonomy","observed_APT_HTTP_package_fetch_with_sensor_and_service_window_evidence",refs
    return "ambiguous","source_event_or_workload_context_unmatched_under_adjudication_rules",refs


def base_sources():
    a,at,ap=historical()
    b,bt,bp=fresh()
    return a|b,at|bt,{"historical":ap,"fresh_archival":bp}


def freeze(out):
    out.mkdir(parents=True,exist_ok=False)
    base,prior,base_pins=base_sources()
    require(sum(map(len,base.values()))==len(prior)==955,"base V1 cohort changed")
    baseline={}
    # Use raw lines for literal byte identity in addition to source identities.
    from evaluate_interval_demo import EVIDENCE,EARLY_FRESH
    for run in base:
        path=(RAW/run/"alerts.json") if (RAW/run/"alerts.json").is_file() else (
            EARLY_FRESH if run=="BEN-01" else EVIDENCE/run/"alerts.json")
        with path.open("rb") as stream:
            for line,raw in enumerate(stream,1):
                item=lc.decode(raw)
                for kind,value in keys(item,raw).items():
                    baseline.setdefault((kind,value),(run,line))
    present=sorted((p for p in (ROOT/"acquisitions").iterdir() if p.is_dir() and not p.name.startswith(".")),key=lambda x:x.name)
    validated=[]
    for path in present:
        require(not path.is_symlink(),"unexpected symlink in published acquisition")
        if not (path/"SHA256SUMS").is_file():
            continue
        m,s,inv=lc.validate_published(path)
        validated.append((lc.clock(m["start_utc"]),path,m,s,inv))
    require(validated,"no finalized acquisition with verified files")
    truth,dups=[],[]
    audit={}
    known={}
    for _,path,meta,stats,inv in sorted(validated):
        manifest_sha=digest(path/"SHA256SUMS")
        with (path/"alerts.jsonl").open("rb") as f:
            records=[(r,lc.alert(r)[0]) for r in f]
        require(meta["event_count"]==len(records),"published acquisition line count mismatch")
        sensor,note=exact_window(path.name,{k for _,r in records if (k:=network_key(r)) is not None})
        index,details,source=workload_evidence(path,manifest_sha)
        before=len(truth)
        for n,(raw,r) in enumerate(records,1):
            current=keys(r,raw)
            previous=next(((kind,baseline[kind,val],"existing_v1") for kind,val in current.items() if (kind,val) in baseline),None)
            if previous is None:
                previous=next(((kind,known[kind,val],"acquisition") for kind,val in current.items() if (kind,val) in known),None)
            item={"run_id":path.name,"arrival_seq":n,"alert_id":r["id"],"manager_timestamp":r["timestamp"]}
            if previous:
                kind,(run,line),domain=previous
                dups.append(item|{"identity_kind":kind,"first_run":run,"first_line":line,"first_domain":domain})
                continue
            for kind,val in current.items():
                known[kind,val]=(path.name,n)
            status,reason,refs=classify(path,n,r,index,details,sensor)
            truth.append(item|{"ground_truth_label":"","label_status":status,"reason":reason,"evidence_refs":" | ".join(sorted(set(refs))),
                               "review_status":"pending_operator_review","source_kind":"suricata_eve" if network_key(r) else "native"})
        audit[path.name]={"manager_alerts":len(records),"retained":len(truth)-before,"manifest_sha256":manifest_sha,"source_sha256":inv,
           "role":meta["declaration"]["role"],"intended_split":meta["declaration"]["intended_split"],
           "graceful_finalization_utc":meta["finalized_at_utc"],"collection_gaps":stats["gap_count"],"workload":source,"eve":note}
    table(out/"ground_truth_v2_acquisitions.csv",truth)
    dupfields=["run_id","arrival_seq","alert_id","manager_timestamp","identity_kind","first_run","first_line","first_domain"]
    with (out/"excluded_duplicates.csv").open("x",encoding="utf-8",newline="") as f:
        writer=csv.DictWriter(f,dupfields)
        writer.writeheader()
        writer.writerows(dups)
    write(out/"ground_truth_evidence.json",{"scope":"finalized only; publication inventory captured once at start",
         "baseline_pins":base_pins,"acquisitions":audit,"rules":{"benign":"successful authorized SSH/lifecycle, scripted FIM or successful ICMP with exact EVE",
         "OOT":"APT HTTP package fetch with verified EVE transaction, expected fields and service window; no benign assumption",
         "IN":"requires actual verified phase behavior; none inferred from routine operations",
         "unresolved":"retained for processing and accepted coverage; excluded from quality denominator",
         "dedup":"physical bytes, stable Manager identity, exact transaction-aware EVE identity or verified native SSH occurrence"},
         "review":"provisional source labels only; never use V2 scores or model predictions for truth",
         "duplicates":Counter(d["first_domain"] for d in dups),"new_alerts":len(truth)})
    names=["ground_truth_v2_acquisitions.csv","excluded_duplicates.csv","ground_truth_evidence.json"]
    write(out/"ground_truth_lock.json",{"implementation_sha256":digest(Path(__file__)),
          "files":{n:digest(out/n) for n in names}})


def evaluate(out):
    lock=read(out/"ground_truth_lock.json")
    require(lock["implementation_sha256"]==digest(Path(__file__)),"label implementation changed after lock")
    require(all(digest(out/n)==sha for n,sha in lock["files"].items()),"ground truth checksum failure")
    evidence=read(out/"ground_truth_evidence.json")
    base,old,base_pins=base_sources()
    require(base_pins==evidence["baseline_pins"],"base V1 sources changed since the lock")
    with (out/"ground_truth_v2_acquisitions.csv").open() as f:
        target={(r["run_id"],int(r["arrival_seq"])):r for r in csv.DictReader(f)}
    require(len(target)==evidence["new_alerts"],"duplicate ground truth occurrence")
    new={}
    for acq,item in evidence["acquisitions"].items():
        path=ROOT/"acquisitions"/acq
        m,_,inv=lc.validate_published(path)
        require(inv==item["source_sha256"] and digest(path/"SHA256SUMS")==item["manifest_sha256"],"acquisition changed after lock")
        with (path/"alerts.jsonl").open("rb") as f:
            new[acq]=[(n,lc.alert(raw)[0]) for n,raw in enumerate(f,1) if (acq,n) in target]
    require(sum(map(len,new.values()))==len(target),"missing retained alerts")
    checkpoint=read(ART/"selection.json")
    require(checkpoint["winner"]=="rule_aware","frozen winner changed")
    summaries,per_class,all_predictions=[],[],[]
    full={}
    for name,candidate in (("winner","rule_aware"),("rule_only","rule_only")):
        bundle_dir=ART/candidate
        require(digest(bundle_dir/"SHA256.json")==checkpoint["bundle_manifest_sha256"][candidate],"bundle not pinned")
        bundle=load(bundle_dir,trusted=True)
        tax=bundle[3]["taxonomy"]
        require(bundle[3]["target_kind"]=="interval" and bundle[3]["confidence_threshold"]==.8,"not frozen Interval threshold")
        require(not {"prior_60s","prior_300s","cold","burst","previous_gap","endpoint_diversity","distinct_families"}
                .intersection(bundle[2].columns),"unexpected history dependency in frozen model")
        old_predictions=[]
        v2_predictions=[]
        for inputs,truth,destination in (({run:list(enumerate(rows,1)) for run,rows in base.items()},old,old_predictions),
                                          (new,target,v2_predictions)):
            for run,records in inputs.items():
                predictor=Predictor(bundle,run)
                for i in range(0,len(records),128):
                    chunk=records[i:i+128]
                    preds=predictor.predict([r for _,r in chunk])
                    for (idx,raw),p in zip(chunk,preds,strict=True):
                        ground=truth[run,idx]
                        require(ground["alert_id"]==raw["id"],"prediction/ground truth alert mismatch")
                        probs=p["class_scores"] or {}
                        destination.append({k:ground[k] for k in ("alert_id","run_id","ground_truth_label","label_status")}
                            |{"manager_line":idx,"prediction":p["predicted_phase_group"] or "__abstain__",
                              "processed":p["class_scores"] is not None,"score_status":p["score_status"],
                              "top_1_before_threshold":max(probs,key=probs.get) if probs else "",
                              "confidence":max(probs.values()) if probs else None,**{f"p_{c}":probs.get(c) for c in tax}})
        all_predictions.extend([p|{"model":name,"origin":origin} for origin,items in (
            ("V1_original",old_predictions),("V2_finalized",v2_predictions)) for p in items])
        baseline={r["run_id"] for r in old_predictions if r["run_id"].startswith("R")}
        cohorts={"historical_V1":[r for r in old_predictions if r["run_id"] in baseline],
                 "fresh_archival_V1":[r for r in old_predictions if r["run_id"] not in baseline],
                 "original_V1_955":old_predictions,"V2_finalized":v2_predictions,"combined":old_predictions+v2_predictions}
        full[name]={}
        for cohort,records in cohorts.items():
            m=metrics(records,tax)
            full[name][cohort]=m
            c=m["closed"]; rej=m["rejection"]
            summaries.append({"cohort":cohort,"model":name,"rows":len(records),"processed":m["processed"],"in_taxonomy":c["support"],
             "ground_truth_coverage":m["ground_truth_coverage"],"benign_rows":rej["benign"]["support"],
             "benign_rejected":rej["benign"]["abstained"],"benign_rejection":rej["benign"]["ratio"],
             "oot_rows":rej["verified_out_of_taxonomy"]["support"],"oot_rejected":rej["verified_out_of_taxonomy"]["abstained"],
             "oot_rejection":rej["verified_out_of_taxonomy"]["ratio"],"accepted":m["accepted"],"accepted_coverage":m["accepted_coverage"],
             "IN_accuracy":c["accuracy_abstentions_wrong"],"IN_macro_f1":c["macro_f1_observed_truth_classes"] if c["support"] else None,
             "open_set_support":m["open_set"]["support"],"open_set_accuracy":m["open_set"]["accuracy"]})
            for class_name,stats in c["per_class"].items():
                per_class.append({"cohort":cohort,"model":name,"class":class_name}|stats)
            table(out/f"confusion_{cohort}_{name}.csv",[{"true_class_or_status":a}|v for a,v in m["confusion_open"].items()])
        full[name]["per_acquisition"]={a:metrics([r for r in v2_predictions if r["run_id"]==a],tax) for a in new}
    table(out/"prediction.csv",all_predictions)
    table(out/"cohort_metrics.csv",summaries)
    table(out/"per_class_metrics.csv",per_class)
    write(out/"evaluation_metrics.json",{"scope":"retrospective V1; V2 acquisitions observed offline and read only","frozen_threshold":0.8,
           "ground_truth_lock_sha256":digest(out/"ground_truth_lock.json"),"models":full,
           "metric_convention":"IN only for multiclass accuracy and macro-F1; null when no IN. Open-set requires correct IN class or abstention on labeled benign/OOT."})
    plots(out,summaries)


def plots(out,summaries):
    by={(s["cohort"],s["model"]):s for s in summaries}
    groups=("historical_V1","V2_finalized","combined")
    marks=(("accepted_coverage","Accepted coverage"),("open_set_accuracy","Labeled open-set accuracy"),
           ("benign_rejection","Benign rejection"),("oot_rejection","Out-of-taxonomy rejection"))
    colors=("#226694","#627859")
    body=[]
    for j,cohort in enumerate(groups):
        x=48+j*350
        body.append(f'<text x="{x}" y="132" font-size="22">{cohort}</text>')
        for i,(key,title) in enumerate(marks):
            y=172+i*88
            body.append(f'<text x="{x}" y="{y}" font-size="15">{title}</text>')
            for k,model in enumerate(("winner","rule_only")):
                rate=by[cohort,model][key]
                y2=y+9+k*21
                body.append(f'<rect x="{x}" y="{y2}" width="215" height="14" rx="2" fill="#e2e9f0"/>')
                if rate:
                    body.append(f'<rect x="{x}" y="{y2}" width="{215*rate}" height="14" rx="2" fill="{colors[k]}"/>')
                txt="n/a" if rate is None else f"{rate:.1%}"
                body.append(f'<text x="{x+225}" y="{y2+12}" font-size="13">{txt}</text>')
    body.extend(['<text x="48" y="542" fill="#226694" font-size="16">Winner</text>',
                 '<text x="172" y="542" fill="#627859" font-size="16">Rule-only</text>'])
    art_svg(out/"cohort_comparison.svg","Frozen V1 Interval on finalized V2 data",
            "Retrospective alert-level rates. The V2 cohort has no verified in-taxonomy alerts.",body)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",choices=("freeze","evaluate"))
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    with threadpool_limits(limits=1):
        {"freeze":freeze,"evaluate":evaluate}[args.stage](args.output)


if __name__=="__main__":
    main()

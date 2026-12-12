"""Frozen Interval V1 diagnostics. Uses only existing cache and locked local truth."""

import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
from xml.sax.saxutils import escape

import numpy as np
from threadpoolctl import threadpool_limits

from siem_ml.alerts import adapt, original_clock
from siem_ml.artifacts import load
from siem_ml.common import digest_file
from siem_ml.datasets import Cache, cache_identity
from siem_ml.evaluation import aligned_scores
from siem_ml.features import MISSING, NOT_APPLICABLE, extract
from siem_ml.prediction import Predictor
from siem_ml.splitting import Taxonomy, split_support, validate_split

REPO = Path(__file__).resolve().parents[3]
OUT = REPO / "ml/outputs/base-ai-v1"
TRUTH = OUT / "local-ground-truth-20261209"
ART = REPO / "ml/artifacts/ait-base-ai-v1/interval-002"
CACHE = REPO / "ml/artifacts/work/ait-cache-v1-txt"
RAW = REPO.parent / "datasets/raw"
PUBLIC = REPO.parent / "datasets/public/AIT-ADS"
FOCUS = ("credential_activity", "network_service_recon")
IN, OOT = "verified_in_taxonomy", "verified_out_of_taxonomy"


def read(path):
    return json.loads(path.read_text())


def write(path, item):
    with path.open("x", encoding="utf-8") as f:
        json.dump(item, f, indent=2, ensure_ascii=False, allow_nan=False)
        f.write("\n")


def table(path, rows):
    with path.open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def summarize(values):
    if not len(values):
        return {}
    vals = np.asarray(values)
    return {key: float(value) for key, value in zip(("min", "p10", "p25", "median", "p75", "p90", "max"),
                                                  np.percentile(vals, (0, 10, 25, 50, 75, 90, 100)))}


def division(a, b):
    return a / b if b else None


def columns(rows, contract):
    return contract.transform({k: np.array(v) for k, v in zip(contract.columns, zip(*rows))})


def replay(bundle, classes):
    model, prep, contract, meta = bundle
    lock = read(TRUTH / "ground_truth_lock.json")
    for name, sha in lock["files"].items():
        require(digest_file(TRUTH / name) == sha, "local truth moved")
    evidence = read(TRUTH / "ground_truth_evidence.json")
    target = {(r["run_id"], r["arrival_seq"]): r for r in evidence["rows"]}
    with (TRUTH / "ground_truth_interval.csv").open() as f:
        labels = {(r["run_id"], int(r["arrival_seq"])): r for r in csv.DictReader(f)}
    require(target.keys() == labels.keys(), "truth alignment failed")
    with (TRUTH / "paired_predictions.csv").open() as f:
        pairs = {(r["run_id"], r["alert_id"]): r for r in csv.DictReader(f)
                 if r["policy"] == "interval" and r["model"] == "winner"}
    saved = {(r["partition"], r["arrival_seq"]): r for raw in
             (REPO.parent / "base-ai-test.9TQEj8mp/existing.interval.jsonl").open("rb") for r in [json.loads(raw)]}
    data, results, parity = [], [], Counter()
    for run in evidence["runs"]:
        name = run["id"]
        path = RAW / name / "alerts.json"
        require(digest_file(path) == evidence["raw_source_sha256"][f"../datasets/raw/{name}/alerts.json"], "raw alert drift")
        records = [json.loads(row) for row in path.open("rb")]
        predictor = Predictor(bundle, name)
        replayed = predictor.predict(records)
        for i, (raw, scored) in enumerate(zip(records, replayed, strict=True), 1):
            key = name, i
            truth = labels[key]
            canonical = adapt(raw, domain="local", partition=name, ordinal=i)
            origin_clock, origin = original_clock(raw, canonical.data)
            as_public = adapt(raw, domain="ait", partition=name, ordinal=i, clock=origin_clock, origin=origin) if origin_clock is not None else None
            local = extract(canonical, None, contract.columns)
            parity["comparable_local_as_ait"] += as_public is not None
            if as_public is not None:
                parity["equal_feature_values_local_as_ait"] += local == extract(as_public, None, contract.columns)
            require(scored["class_scores"] == saved[key]["class_scores"] and scored["dedup_key"] == saved[key]["dedup_key"],
                    "score or identity differs from archived frozen output")
            require(raw["id"] == truth["alert_id"] == target[key]["alert_id"], "local alert IDs do not match")
            accepted = scored["predicted_phase_group"] or "__abstain__"
            require(accepted == pairs[name, raw["id"]]["prediction"], "prior evaluation prediction drift")
            raw_probs = scored["class_scores"]
            order = sorted(classes, key=lambda c: (-raw_probs[c], classes.index(c)))
            gt = truth["ground_truth_label"]
            cohort = gt if truth["label_status"] == IN else "verified_OOT" if truth["label_status"] == OOT else "unresolved"
            data.append(local)
            results.append({"run_id":name,"arrival_seq":i,"alert_id":raw["id"],"source_event_group":truth["source_event_group"],
                "source_family":canonical.source,"rule_id":raw["rule"].get("id"),"observed_event":truth["observed_event"],
                "label_status":truth["label_status"],"truth_label":gt,"cohort":cohort,
                "top_1":order[0],"top_1_probability":raw_probs[order[0]],"top_2":order[1],
                "top_2_probability":raw_probs[order[1]],"top_3":order[2],
                "confidence_margin":raw_probs[order[0]]-raw_probs[order[1]],"truth_probability":raw_probs.get(gt),
                "truth_rank":order.index(gt)+1 if gt else None,"credential_probability":raw_probs["credential_activity"],
                "accepted_at_frozen_threshold":accepted!="__abstain__","frozen_prediction":accepted,
                "unseen_features":"|".join(scored["unseen_feature_categories"]),
                **{f"p_{c}":raw_probs[c] for c in classes}})
    require(len(results)==934 and len(saved)==934, "unexpected local scope")
    transformed=columns(data,contract)
    x=prep.transform(transformed)
    independent=aligned_scores(model,x,len(classes))
    require(np.array_equal(independent, np.array([[r[f"p_{c}"] for c in classes] for r in results])), "direct preprocessor parity failed")
    return results, data, x, parity, evidence


def summaries(rows):
    pools=defaultdict(list)
    for row in rows:
        cohort=row["cohort"]
        for grouping,key in (("cohort","all"),("run",row["run_id"]),("event_kind",row["observed_event"]),
                             ("source_event_group",row["source_event_group"]),("source",row["source_family"])):
            pools[cohort,grouping,key].append(row)
    return [{"cohort":cohort,"slice":mode,"key":key,"rows":len(pool),
             "accepted_at_0_80":sum(x["accepted_at_frozen_threshold"] for x in pool),
             "top1_correct":sum(x["truth_rank"]==1 for x in pool) if pool[0]["truth_label"] else None,
             "top2_correct":sum(x["truth_rank"]<=2 for x in pool) if pool[0]["truth_label"] else None,
             "top3_correct":sum(x["truth_rank"]<=3 for x in pool) if pool[0]["truth_label"] else None,
             "top1_distribution":json.dumps(Counter(x["top_1"] for x in pool),sort_keys=True),
             "top1_confidence_distribution":json.dumps(summarize([x["top_1_probability"] for x in pool])),
             "truth_probability_distribution":json.dumps(summarize([x["truth_probability"] for x in pool if x["truth_probability"] is not None])),
             "credential_probability_distribution":json.dumps(summarize([x["credential_probability"] for x in pool])),
             "top2_confidence_distribution":json.dumps(summarize([x["top_2_probability"] for x in pool])),
             "margin_distribution":json.dumps(summarize([x["confidence_margin"] for x in pool]))}
            for (cohort,mode,key),pool in sorted(pools.items())]


def sweep(rows, classes):
    result=[]
    for t in [i/100 for i in range(0,96,5)]:
        accepted=[r for r in rows if r["top_1_probability"]>=t]
        ins=[r for r in rows if r["label_status"]==IN]
        oot=[r for r in rows if r["label_status"]==OOT]
        in_acc=[r for r in accepted if r["label_status"]==IN]
        valid_oot=sum(r["top_1_probability"]<t for r in oot)
        n_correct=sum(r["truth_rank"]==1 for r in in_acc)
        stat={"threshold":t,"accepted_all":len(accepted),"coverage_all":division(len(accepted),len(rows)),
              "accepted_IN":len(in_acc),"coverage_IN":division(len(in_acc),len(ins)),
              "accepted_accuracy_IN":division(n_correct,len(in_acc)),
              "selective_risk_IN":1-division(n_correct,len(in_acc)) if in_acc else None,
              "accuracy_IN_abstain_wrong":division(n_correct,len(ins)),
              "OOT_rejected":valid_oot,"OOT_rejection_rate":division(valid_oot,len(oot)),
              "OOT_false_acceptance_rate":division(len(oot)-valid_oot,len(oot)),
              "open_set_accuracy":division(n_correct+valid_oot,len(ins)+len(oot))}
        vals=[]
        for c in classes:
            true=sum(r["truth_label"]==c for r in ins)
            pred=sum(r["top_1"]==c for r in in_acc)
            tp=sum(r["top_1"]==c and r["truth_label"]==c for r in in_acc)
            f=division(2*tp,true+pred)
            stat |= {c+"_precision":division(tp,pred),c+"_recall":division(tp,true),c+"_f1":f}
            if true:
                vals.append(f)
        stat["macro_F1_supported_truth_classes"]=division(sum(vals),len(vals))
        result.append(stat)
    return result


def raw_public_parity(cache, split, contract, taxonomy):
    reports={}
    # Check two early raw records for each focus class and role if the raw location is within the 32 MiB inspection budget.
    for role,scenarios in split.items():
        picked=[]
        for focus in FOCUS:
            index=taxonomy.classes.index(focus)
            candidates=[]
            for name in scenarios:
                mem=cache.rows(name)
                mask=taxonomy.labels(mem)==index
                for rec in mem[mask][:2]:
                    candidates.append((int(rec["ordinal"]),name,focus,rec))
            picked += sorted(candidates,key=lambda x:x[0])[:2]
        targets=defaultdict(dict)
        for ordinal,name,focus,record in picked:
            targets[name][ordinal]=(focus,record)
        done=[]
        for name,needed in targets.items():
            file=PUBLIC/"ait_ads"/f"{name}_wazuh.json"
            with file.open("rb") as f:
                for i,line in enumerate(f,1):
                    if i in needed:
                        raw=json.loads(line)
                        focus,rec=needed.pop(i)
                        alert=adapt(raw,domain="ait",partition=name,ordinal=i)
                        require(alert.dedup_key==rec["key"].tobytes(),"public raw/cache key mismatch")
                        expected=tuple(cache.vocab[c][rec[c]] if c in cache.vocab else rec[c].item() for c in contract.columns)
                        require(extract(alert,None,contract.columns)==expected,"public raw/cache feature parity failed")
                        done.append({"scenario":name,"raw_ordinal":i,"truth_class":focus,"matched_all_features":True})
                    if not needed or f.tell()>=32*1024**2:
                        break
        reports[role]={"matches":done,"outside_read_budget":sum(len(v) for v in targets.values())}
    return reports


def profile(counts, columns_, data):
    for col, values in zip(columns_,data,strict=True):
        unique, n=np.unique(values,return_counts=True)
        counts[col].update({str(v):int(k) for v,k in zip(unique,n)})


def feature_slices(cache, split, taxonomy, contract, prep, model, sample, local_data, local, x):
    profiles=defaultdict(lambda: defaultdict(Counter))
    encoded=defaultdict(lambda: [0,0,0])
    performance=defaultdict(Counter)
    focus_idxs={taxonomy.classes.index(c):c for c in FOCUS}
    feats=prep.numeric+tuple(prep.encoder.get_feature_names_out(prep.categories))
    blocks={name:[] for name in contract.columns}
    for j,name in enumerate(feats):
        for key in contract.columns:
            if name==key or name.startswith(key+"_"):
                blocks[key].append(j)
    require(set(sum(blocks.values(),[]))==set(range(len(feats))) and sum(map(len,blocks.values()))==len(feats),
            "expanded feature attribution columns do not partition model input")
    require(x.shape[1]==model.coef_.shape[1]==len(feats),"model and feature schema shape mismatch")
    attribution=[]
    for name,indexes in blocks.items():
        weights=model.coef_[:,indexes]
        attribution.append({"cohort":"frozen_coefficients","feature":name,"expanded_dimensions":len(indexes),
                            "max_abs_class_pair_coefficient":float(np.max(np.ptp(weights,axis=0))),
                            "mean_actual_margin_contribution":None,"mean_abs_actual_margin_contribution":None,
                            "n":None,"margin":"max across all class pairs per encoded dimension"})

    def add(group, data, xp, target):
        profile(profiles[group],contract.columns,[data[k] for k in contract.columns])
        encoded[group][0]+=xp.shape[0]
        encoded[group][1]+=xp.nnz
        encoded[group][2]+=xp.shape[0]*xp.shape[1]
        if target is None:
            return
        probs=aligned_scores(model,xp,len(taxonomy.classes))
        ranks=np.argsort(-probs,axis=1,kind="stable")
        stat=performance[group]
        stat.update({"rows":len(probs),"top1_correct":int((ranks[:,0]==target).sum()),
                     "top2_correct":int((ranks[:,:2]==target).any(axis=1).sum()),
                     "top3_correct":int((ranks[:,:3]==target).any(axis=1).sum()),
                     "accepted":int((probs.max(axis=1)>=.8).sum()),
                     "accepted_correct":int(((ranks[:,0]==target)&(probs.max(axis=1)>=.8)).sum())})
        stat.update({"truth_class_probability_sum":float(probs[:,target].sum())})

    for role,beds in split.items():
        for bed in beds:
            rows=cache.rows(bed)
            subsets=[(role,rows)]
            if role=="train":
                subsets.append(("fit_sample",rows[sample["rows_by_scenario"][bed]]))
            for scope,source_rows in subsets:
                y=taxonomy.labels(source_rows)
                for idx,c in focus_idxs.items():
                    chosen=source_rows[y==idx]
                    for start in range(0,len(chosen),2048):
                        chunk=chosen[start:start+2048]
                        raw={k:cache.vocab[k][chunk[k]] if k in cache.vocab else chunk[k] for k in contract.columns}
                        xp=prep.transform(contract.transform(raw))
                        add((scope,c),raw,xp,idx)
    local_raw={k:np.asarray(v) for k,v in zip(contract.columns,zip(*local_data))}
    local_groups=(*FOCUS,"verified_OOT","unresolved")
    expanded_weights={}
    for c in local_groups:
        loc=[i for i,r in enumerate(local) if r["cohort"]==c]
        if not loc:
            continue
        sub=x[loc]
        idx=taxonomy.classes.index(c) if c in taxonomy.classes else None
        add(("local",c),{k:v[loc] for k,v in local_raw.items()},sub,idx)
        probs=aligned_scores(model,sub,len(taxonomy.classes))
        order=np.argsort(-probs,axis=1,kind="stable")
        first=np.full(len(loc),idx) if idx is not None else order[:,0]
        rival=np.where(order[:,0]==first,order[:,1],order[:,0])
        delta=model.coef_[first]-model.coef_[rival]
        intercept=model.intercept_[first]-model.intercept_[rival]
        dense=sub.toarray()
        fitted_delta=np.sum(dense*delta,axis=1)+intercept
        require(np.allclose(fitted_delta,np.log(probs[np.arange(len(loc)),first]/probs[np.arange(len(loc)),rival]),atol=1e-10),
                "logit attribution formula mismatch")
        for key,indexes in blocks.items():
            vals=(dense[:,indexes]*delta[:,indexes]).sum(axis=1)
            attribution.append({"cohort":c,"feature":key,"expanded_dimensions":len(indexes),
                "max_abs_class_pair_coefficient":None,"mean_actual_margin_contribution":float(vals.mean()),
                "mean_abs_actual_margin_contribution":float(np.abs(vals).mean()),"n":len(loc),
                "margin":"true class vs highest competing class" if idx is not None else "top-1 vs top-2"})
        expanded_weights[c]={"mean_intercept_margin":float(intercept.mean()),"mean_total_logit_margin":float(fitted_delta.mean()),
                              "rivals":dict(Counter(taxonomy.classes[i] for i in rival))}
    vocab={k:set(map(str,v)) for k,v in zip(prep.categories,prep.encoder.categories_,strict=True)}
    rows=[]
    for (scope,c), values in profiles.items():
        for key,counts in values.items():
            n=sum(counts.values())
            public_counts=profiles.get(("fit_sample",c),{}).get(key,Counter())
            source_counts=Counter({k:v for k,v in counts.items() if k not in (MISSING,NOT_APPLICABLE,"-1")})
            public_known=set(public_counts)-{MISSING,NOT_APPLICABLE,"-1"}
            ratios={name:division(counts.get(value,0),n) for name,value in (("missing",MISSING),("not_applicable",NOT_APPLICABLE),("numeric_sentinel","-1"))}
            rows.append({"partition":scope,"cohort":c,"feature":key,"rows":n,"vocabulary":len(counts),
                "category_vocabulary_overlap_with_same_class_fit":len(set(source_counts)&public_known) if key in vocab else None,
                "same_class_fit_vocabulary":len(public_known) if key in vocab else None,
                "known_value_count_in_same_class_fit":sum(v for k,v in source_counts.items() if k in public_known) if key in vocab else None,
                "global_encoder_unseen_rate":division(sum(v for k,v in counts.items() if k not in vocab[key]),n) if key in vocab else None,
                **ratios,"matrix_density":division(encoded[scope,c][1],encoded[scope,c][2]),
                "distribution_json":json.dumps(dict(counts.most_common()),sort_keys=True)})
    return rows,attribution,{f"{a}/{b}":dict(v) for (a,b),v in performance.items()},expanded_weights


def art_svg(path,title,subtitle,body):
    with path.open("x") as f:
        f.write('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1100 560" width="1100" height="560">')
        f.write('<rect width="1100" height="560" fill="#fafcfe"/><g font-family="sans-serif" fill="#18293b">')
        f.write(f'<text x="45" y="63" font-size="31" font-weight="bold">{escape(title)}</text>')
        f.write(f'<text x="45" y="94" font-size="15">{escape(subtitle)}</text>')
        f.write("".join(body)+"</g></svg>\n")


def plots(output,local,thresholds,shift):
    colors=["#17598e","#ce583d","#47745a"]
    cohorts=(*FOCUS,"verified_OOT")
    title=("Top-1 confidence by local cohort","Frozen threshold 0.80. Each cohort distribution sums to 100%.")
    body=[]
    for j,y in enumerate((475,405,335,265,195)):
        n=j*0.25
        body.extend([f'<line x1="70" y1="{y}" x2="1010" y2="{y}" stroke="#d2dce4"/>',
                     f'<text x="30" y="{y+5}" font-size="13">{n:.0%}</text>'])
    for j,c in enumerate(cohorts):
        values=[r["top_1_probability"] for r in local if r["cohort"]==c]
        bins,_=np.histogram(values,bins=np.linspace(0,1,21))
        for i,n in enumerate(bins/len(values)):
            x=75+i*46+j*12
            body.append(f'<rect x="{x}" y="{475-n*280}" width="10" height="{n*280}" fill="{colors[j]}"/>')
        body.append(f'<text x="{80+j*315}" y="535" font-size="16" fill="{colors[j]}">{c} (n={len(values)})</text>')
    for idx in range(0,21,4):
        x=73+idx*46
        body.append(f'<text x="{x}" y="504" font-size="14">{idx/20:.1f}</text>')
    body.append('<line x1="810" y1="175" x2="810" y2="475" stroke="#444" stroke-dasharray="6 6"/>')
    art_svg(output/"confidence_distribution.svg",*title,body)
    xy=[(70+930*r["coverage_IN"],475-280*r["selective_risk_IN"],r["threshold"]) for r in thresholds if r["accepted_IN"]]
    body=[f'<line x1="70" y1="{475-i*70}" x2="1000" y2="{475-i*70}" stroke="#d2dce4"/>'
          f'<text x="24" y="{480-i*70}" font-size="14">{i/4:.0%}</text>' for i in range(5)]
    body+=['<polyline fill="none" stroke="#17598e" stroke-width="4" points="'+ " ".join(f"{a},{b}" for a,b,_ in xy)+'"/>']
    marked=defaultdict(list)
    for x,y,t in xy:
        if t in (0,.8,.95):
            marked[x,y].append(f"{t:.2f}")
    for (x,y),values in marked.items():
        body.append(f'<circle cx="{x}" cy="{y}" r="6" fill="#ce583d"/>'
                    f'<text x="{min(x+12,930)}" y="{y-11}">t={" / ".join(values)}</text>')
    body.append('<text x="70" y="524" font-size="16">Accepted coverage on verified in-taxonomy alerts</text>')
    for idx in range(5):
        body.append(f'<text x="{70+idx*225}" y="500" font-size="14">{idx/4:.0%}</text>')
    art_svg(output/"risk_coverage.svg","Selective risk vs coverage","One retrospective local cohort. Overlapping thresholds can produce identical points.",body)
    index={(r["partition"],r["cohort"],r["feature"]):r for r in shift}
    body=[]
    for i,c in enumerate(FOCUS):
        y=170+i*170
        body.append(f'<text x="52" y="{y-20}" font-size="20">{c}</text>')
        for j,scope in enumerate(("fit_sample","validation","test","local")):
            row=index[scope,c,"rule_id"]
            frac=row["global_encoder_unseen_rate"]
            body.extend([f'<text x="55" y="{y+j*33+15}" font-size="15">{scope}</text>',
                         f'<rect x="180" y="{y+j*33}" width="750" height="18" fill="#e2ebf4"/>',
                         f'<rect x="180" y="{y+j*33}" width="{750*frac}" height="18" fill="{colors[i]}"/>',
                         f'<text x="955" y="{y+j*33+15}" font-size="15">{frac:.1%}</text>'])
    art_svg(output/"source_target_features.svg","Rule ID unseen rate by true class",
            "Unseen relative to the frozen encoder. fit_sample is the exact training sample.",body)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    out=parser.parse_args().output
    out.mkdir(parents=True,exist_ok=False)
    selected=read(ART/"selection.json")
    bundle_dir=ART/selected["winner"]
    require(digest_file(bundle_dir/"SHA256.json")==selected["bundle_manifest_sha256"][bundle_dir.name],"bundle not selected")
    bundle=load(bundle_dir,trusted=True)
    model,prep,contract,meta=bundle
    require(meta["target_kind"]=="interval" and meta["confidence_threshold"]==.8,"unexpected Interval bundle")
    tax=meta["taxonomy"]
    split=read(bundle_dir/"split_manifest.json")
    require(digest_file(CACHE/"manifest.json")==split["cache_manifest_sha256"],"wrong frozen training cache")
    cache=Cache(CACHE)
    require(cache.info["sha256"]==split["cache_sha256"] and cache.info["dataset"]==read(bundle_dir/"dataset_manifest.json"),
            "untrusted public cache data")
    ident=cache_identity(cache.info["names"],meta["history"])
    require(all(cache.info["identity"][k]==v for k,v in ident.items()),"projection source changed")
    taxonomy=Taxonomy(cache,"interval",meta["label_policy"],class_order=tax)
    validate_split(list(cache.info["scenarios"]),split["partitions"])
    require(split_support(cache,taxonomy,split["partitions"])==split["support"],"frozen split support mismatch")
    sample=read(bundle_dir/"sampling_manifest.json")
    with threadpool_limits(limits=1):
        local,raw,x,parity,ev=replay(bundle,tax)
        table(out/"interval_pre_abstention_analysis.csv",local)
        table(out/"interval_class_probability_summary.csv",summaries(local))
        thresholds=sweep(local,tax)
        table(out/"interval_threshold_sweep.csv",thresholds)
        mat=Counter((r["truth_label"],r["top_1"]) for r in local if r["label_status"]==IN)
        table(out/"pre_threshold_confusion_matrix.csv",[{"ground_truth":c}|{p:mat[c,p] for p in tax} for c in tax])
        table(out/"pre_threshold_oot_predictions.csv",[{"top1":c,"rows":sum(r["cohort"]=="verified_OOT" and r["top_1"]==c for r in local)} for c in tax])
        public_parity=raw_public_parity(cache,split["partitions"],contract,taxonomy)
        frozen_ref=read(bundle_dir/"reload_reference.json")
        z=cache.rows(frozen_ref["scenario"])[frozen_ref["positions"]]
        p=aligned_scores(model,prep.transform(cache.columns(z,contract)),len(tax))
        require(np.array_equal(p,np.asarray(frozen_ref["probabilities"])),"frozen public reload reference mismatch")
        shift,attribution,source_perf,margin=feature_slices(cache,split["partitions"],taxonomy,contract,prep,model,sample,raw,local,x)
        table(out/"interval_domain_shift_metrics.csv",shift)
        table(out/"interval_feature_importance.csv",attribution)
        write(out/"interval_feature_contract_audit.json",{"model_version":meta["model_version"],
           "estimator":type(model).__name__,"candidate_settings":read(bundle_dir/"metrics.json")["candidate"],
           "frozen_threshold":meta["confidence_threshold"],"columns":contract.snapshot(),
           "preprocess":{"categorical":list(prep.categories),"numeric":list(prep.numeric),"max_categories":prep.encoder.max_categories,
                         "handle_unknown":prep.encoder.handle_unknown,"scale_numeric":"StandardScaler(with_mean=False)",
                         "expanded_features":int(x.shape[1]),"dtype":str(x.dtype),"text_features":None,"history_features":None},
           "clock_policy":meta["clock_policy"],"label_policy":meta["label_policy"],"parity":dict(parity),
           "local_exact_vs_archived_and_direct_features":len(local),"public_reload_reference_rows":len(p),
           "public_raw_cache_parity":public_parity,"public_roles":split["partitions"],"public_full_support":split["support"],
           "fit_sample_counts":sample["counts"],"public_cache_manifest_sha256":split["cache_manifest_sha256"],
           "scores_and_mean_truth_probability_sum":source_perf,"attribution_mean_margins":margin,
           "review_target":"BASE_AI_V1_GAP_ANALYSIS.md unavailable in this workspace; reviewed BASE_AI_V1_ROOT_CAUSE_ANALYSIS.md",
           "limitations":["Source scan used bounded raw witnesses and verified hash-bound cache, not a raw re-audit.",
               "Shared extractor parity covers feature values, not equivalence of source event populations or phase labels.",
               "Missing HTTP fields for native SSH and EVE-only categories are intentional representations; actual rates are tabulated."]})
        pools=defaultdict(list)
        for r in local:
            pools[r["cohort"]].append(r)
        write(out/"interval_adaptation_feasibility.json",{
           "status":"diagnostic_only_no_admitted_supervised_reference",
           "verified_ground_truth_provisional":True,"operator_review_status":"pending_operator_review",
           "admitted_independent_local_acquisitions":0,"independence_unit":"session/episode plus acquisition and environment lineage",
           "cohorts":{key:{"manager_alerts":len(rows),"source_event_groups":len({r["source_event_group"] for r in rows}),
                           "runs":dict(Counter(r["run_id"] for r in rows)),
                           "evidence_strength":"paired EVE/HTTP/flow" if key in ("network_service_recon","verified_OOT")
                               else "embedded original sshd/PAM and episode/peer linkage" if key=="credential_activity" else "unresolved",
                           "independent_environment_groups_observed":1} for key,rows in pools.items()},
           "proposed": {"fit":"distinct acquisition groups with reviewed phase attribution; keep source aliases together",
                        "calibration":"later group-disjoint local runs with IN and OOT; kept out of fit",
                        "test":"prospective group-disjoint by host/collection epoch including benign, OOT and all intended IN classes",
                        "local_existing_role":"retrospective development diagnostics only"},
           "approaches":{"feature_alignment":"use auth semantics and source provenance; do not remap unseen IDs to arbitrary AIT rules",
                         "confidence_calibration":"possible only on independent calibration data and after checking Top-1 discrimination",
                         "class_specific_threshold":"can only accept or reject the top label; examine class and OOT selective risk",
                         "domain_invariant_semantics":"explicit authentication protocol, outcome, PAM lifecycle and trusted numeric witness",
                         "local_only":"blocked by provisional labels, too few independent classes/environments",
                         "public_plus_local":"eligible only after semantic label alignment, signed review and group-aware data gates",
                         "sample_weighting":"reduce alias and run dominance; cannot add missing support",
                         "open_set":"separate rejection evidence for unknown source/behavior; evaluate on matched recon and repeated HTTP"}})
        plots(out,local,thresholds,shift)


if __name__=="__main__":
    main()

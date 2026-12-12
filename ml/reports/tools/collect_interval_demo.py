"""Separate V1 demo acquisition for bounded, authorized routine lab operations."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from hashlib import sha256
import http.client
import json
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import uuid4

try:
    import local_collection as lc
except ModuleNotFoundError:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"v2/src"))
    from siem_priority import local_collection as lc

VM="192.168.92.143"
PEER=f"vanh@{VM}"
CLIENT="192.168.92.1"
REMOTE_REPO="/home/vanh/SIEM/soc-detection-lab"
DATASET="/home/vanh/SIEM/datasets/v1-interval-demo"
SSH=["ssh","-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","ConnectTimeout=4",PEER]
TOOLS=["id -un","systemctl is-active ssh.service"]
MAX_EVE_BYTES=8*1024**2
EVE_SOURCE=Path("/var/log/suricata/eve.json")


def plan(http_port,sudo):
    steps=[{"action":"authorized_account_identity","command":TOOLS[0]},
           {"action":"read_known_service_status","command":TOOLS[1]},
           {"action":"single_echo","target":VM}]
    if http_port:
        steps.append({"action":"existing_http_health","target":VM,"port":http_port,"method":"HEAD","path":"/"})
    if sudo:
        steps.append({"action":"authorized_sudo_id","command":"sudo -n -- /usr/bin/id -un"})
    return {"scope":"routine authorized VMnet8 operations","source":CLIENT,"destination":PEER,
            "collector_source":lc.DEFAULT_SOURCE,"dataset":DATASET,"intended_role":"evaluation","steps":steps}


def ssh(command,data=b"",timeout=18):
    result=subprocess.run([*SSH,command],input=data,capture_output=True,timeout=timeout)
    if result.returncode:
        raise ValueError(f"Ubuntu command returned {result.returncode}")
    return result.stdout


def idle(work):
    roots=[*work.glob("workloads/*/spool"),*work.glob("spool/*")]
    for candidate in roots:
        if (candidate/"spool.sqlite").is_file() and not lc.status(candidate)["finalized_at_utc"]:
            raise ValueError(f"unfinished collector spool: {candidate}")


def actions(config,episode,timeline):
    for spec in config["steps"]:
        event={"episode_id":episode,"action":spec,"start_utc":lc.now()}
        try:
            if spec["action"]=="single_echo":
                proc=subprocess.run(["ping","-4","-n","1","-w","1500",VM],capture_output=True,timeout=5)
                event["exit_code"]=proc.returncode
            elif spec["action"]=="existing_http_health":
                conn=http.client.HTTPConnection(VM,spec["port"],timeout=3,source_address=(CLIENT,0))
                try:
                    conn.connect()
                    event["client_port"]=conn.sock.getsockname()[1]
                    conn.request("HEAD","/",headers={"Connection":"close"})
                    with conn.getresponse() as res:
                        event["http_status"]=res.status
                finally:
                    conn.close()
            else:
                command=spec["command"]
                # Capture the exact SSH client port as corroboration for possible Manager alerts.
                response=ssh("printf '%s\\n' \"$SSH_CONNECTION\" && "+command,timeout=10).decode("utf-8").splitlines()
                source,port,server,dport=response[0].split()
                if (source,server,dport)!=(CLIENT,VM,"22"):
                    raise ValueError("unexpected SSH endpoints")
                event["client_port"]=int(port)
                observed="\n".join(response[1:])
                event["source_stdout_sha256"]=sha256(observed.encode()).hexdigest()
                event["source_stdout_excerpt"]=observed[:512]
                event["exit_code"]=0
        except (OSError,ValueError,subprocess.SubprocessError) as error:
            event["error"]=type(error).__name__
        event["end_utc"]=lc.now()
        with timeline.open("ab") as f:
            f.write(lc.json_bytes(event)+b"\n")
            f.flush()
        sleep(2)


def source_facts(command):
    result=subprocess.run(command,capture_output=True,check=True,timeout=10)
    return result.stdout.decode().strip()


def run(work,config):
    with lc.lock(work/"automated-workload.lock"):
        idle(work)
        topology=ssh("printf '%s\\n' \"$SSH_CONNECTION\"").decode().split()
        if len(topology)!=4 or topology[0]!=CLIENT or topology[2:]!=[VM,"22"]:
            raise ValueError("authenticated SSH topology differs from the approved lab topology")
        manager=source_facts(["docker","exec","wazuh-manager","/var/ossec/bin/wazuh-control","info"])
        manager_version=next((s.split("=",1)[1].strip('"') for s in manager.splitlines() if s.startswith("WAZUH_VERSION=")),None)
        if not manager_version:
            raise ValueError("Wazuh Manager version unavailable")
        facts=lc.decode(ssh(shlex.join(["python3",f"{REMOTE_REPO}/ml/v2/tools/lab_workload_ubuntu.py","facts"])))
        eid=f"v1-demo-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid4().hex[:8]}"
        path=work/"v1-demo"/eid
        path.mkdir(parents=True)
        print(f"Episode {eid} | {path}",flush=True)
        spool=path/"spool"
        meta={"manager_version":manager_version,"agent_version":facts["agent_version"],"suricata_version":facts["suricata_version"],
              "ruleset_identity":"; ".join(f"{v}  {k}" for k,v in sorted(facts["ruleset_sha256"].items())),
              "fim_configuration_identity":"unknown","scenario":"V1 demo routine evidence candidate",
              "independence_group":eid,"role":"evaluation","intended_split":"evaluation"}
        lc.initialize(spool,eid,meta,lc.DEFAULT_SOURCE,"wazuh-manager","end")
        timeline=path/"activity.jsonl"
        lc.exclusive(timeline,b"")
        status="completed"
        with ThreadPoolExecutor(max_workers=1) as pool:
            source=lc.build_source(spool)
            task=pool.submit(lc.collect,spool,source,2,64*1024**2)
            try:
                deadline=monotonic()+30
                while not lc.status(spool)["last_source_read_utc"]:
                    if task.done():
                        task.result()
                        raise ValueError("collector stopped before source readiness")
                    if monotonic()>=deadline:
                        raise ValueError("Manager source did not become readable")
                    sleep(.25)
                actions(config,eid,timeline)
                sleep(15)
            except KeyboardInterrupt:
                status="interrupted"
            finally:
                lc.request_stop(spool)
            task.result()
        frame={"episode_id":eid,"status":status,"plan":config,"timeline":timeline.read_text(encoding="utf-8")}
        lc.write_doc(path/"execution-manifest.json",frame)
        publish(path)


def publish(path):
    frame=lc.decode((path/"execution-manifest.json").read_bytes())
    spool=path/"spool"
    if not lc.status(spool)["finalized_at_utc"]:
        lc.finalize(spool,lc.build_source(spool),30,64*1024**2)
    transfer=lc.SSHTransport(PEER,f"{REMOTE_REPO}/ml/v2/src/siem_priority/local_collection.py",DATASET)
    if not lc.push_pending(spool,transfer)["published"]:
        raise ValueError("Manager acquisition not published")
    data=lc.json_bytes(frame)
    answer=lc.decode(ssh(shlex.join(["python3",f"{REMOTE_REPO}/ml/reports/tools/collect_interval_demo.py","seal"]),
                         data,timeout=60))
    if answer.get("execution_sha256")!=lc.checksum(data):
        raise ValueError("Ubuntu evidence receipt mismatch")
    print(json.dumps(answer,indent=2))


def wire(row):
    return (lc.clock(row["timestamp"]),int(Decimal(str(row["flow_id"]))),str(row["alert"]["signature_id"]),
            row.get("proto"),row.get("src_ip"),str(row.get("src_port","")),row.get("dest_ip"),
            str(row.get("dest_port","")),str(row.get("tx_id","")))


def seal(data):
    frame=lc.decode(data)
    eid=lc.name_token(frame["episode_id"])
    root=Path(DATASET)
    acquisition=root/"acquisitions"/eid
    meta,stats,_=lc.validate_published(acquisition)
    lo,hi=map(lc.clock,(meta["start_utc"],meta["end_utc"]))
    events=[lc.decode(line) for line in frame["timeline"].encode().splitlines()]
    for item in events:
        if item["episode_id"]!=eid or not lo<=lc.clock(item["start_utc"])<=lc.clock(item["end_utc"])<=hi:
            raise ValueError("activity evidence outside the acquisition")
    path=root/"manifests"
    path.mkdir(exist_ok=True,mode=0o700)
    target=path/f"{eid}.evidence"
    request_sha=lc.checksum(data)
    with lc.lock(path/f".{eid}.lock"):
        if target.exists():
            receipt=lc.decode((target/"receipt.json").read_bytes())
            if (receipt["execution_sha256"]!=request_sha or receipt["manager_manifest_sha256"]!=lc.file_sha(acquisition/"SHA256SUMS")
                    or any(lc.file_sha(target/name)!=value for name,value in receipt["files_sha256"].items())):
                raise ValueError("evidence frame differs from already published episode")
            return receipt
        with TemporaryDirectory(dir=path) as tmp:
            stage=Path(tmp)/"published"
            stage.mkdir(mode=0o700)
            lc.write_doc(stage/"execution-manifest.json",frame)
            line_map={}
            brackets=[False,False]
            sensor=EVE_SOURCE
            taken=0
            with (stage/"eve-lab-window.jsonl").open("xb") as out:
                if sensor.is_file():
                    with sensor.open("rb") as source:
                        source.seek(0,2)
                        limit=source.tell()
                        start=max(0,limit-MAX_EVE_BYTES)
                        source.seek(start)
                        if start:
                            source.readline()
                        while source.tell()<limit:
                            raw=source.readline(limit-source.tell())
                            if not raw.endswith(b"\n"):
                                break
                            try:
                                obj=lc.decode(raw)
                                at=lc.clock(obj.get("timestamp"))
                            except ValueError:
                                continue
                            brackets[0]|=at<=lo
                            brackets[1]|=at>=hi
                            if not(lo<=at<=hi and {obj.get("src_ip"),obj.get("dest_ip")}=={CLIENT,VM}):
                                continue
                            out.write(raw)
                            taken+=1
                            if obj.get("event_type")=="alert":
                                try:
                                    line_map.setdefault(wire(obj),[]).append(taken)
                                except (ValueError,KeyError,ArithmeticError):
                                    pass
            with ((stage/"ground_truth_candidates.csv").open("x",newline="",encoding="utf-8") as truth,
                  (acquisition/"alerts.jsonl").open("rb") as manager_stream):
                writer=csv.writer(truth)
                writer.writerow(["episode_id","manager_line","alert_id","candidate_status","activity_refs","raw_eve_refs","review_status"])
                for n,raw in enumerate(manager_stream,1):
                    obj,at=lc.alert(raw)
                    evidence=obj.get("data",{})
                    pair=[]
                    if isinstance(evidence,dict) and evidence.get("event_type")=="alert":
                        try:
                            pair=line_map.get(wire(evidence),[])
                        except (ValueError,KeyError,ArithmeticError):
                            pass
                    refs=[]
                    if pair and evidence.get("proto")=="ICMP":
                        refs=[str(i) for i,event in enumerate(events,1) if event["action"]["action"]=="single_echo"
                              and event.get("exit_code")==0 and lc.clock(event["start_utc"])<=at
                              <=lc.clock(event["end_utc"])+timedelta(seconds=20)
                              and evidence.get("src_ip")==CLIENT and evidence.get("dest_ip")==VM
                              and str(evidence.get("icmp_type"))=="8"]
                    writer.writerow([eid,n,obj["id"],"benign_candidate" if len(refs)==1 else "unresolved",
                                     ",".join(refs),",".join(map(str,pair)),"pending_operator_review"])
            records={f.name:lc.file_sha(f) for f in stage.iterdir()}
            receipt={"episode_id":eid,"execution_sha256":request_sha,"manager_rows":meta["event_count"],
              "manager_manifest_sha256":lc.file_sha(acquisition/"SHA256SUMS"),"eve_rows":taken,
              "eve_tail_brackets_window":all(brackets),"eve_scan_limit_bytes":MAX_EVE_BYTES,
              "collection_gaps":stats["gap_count"],"files_sha256":records,"ground_truth_approved":False}
            lc.write_doc(stage/"receipt.json",receipt)
            lc.sync_dir(stage)
            stage.rename(target)
            lc.sync_dir(path)
    return receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("plan","run","finish","seal"))
    parser.add_argument("--work",type=Path,default=Path(__file__).resolve().parent)
    parser.add_argument("--episode")
    parser.add_argument("--http-port",type=int,choices=range(1,65536),metavar="PORT")
    parser.add_argument("--allow-sudo-id",action="store_true")
    parser.add_argument("--confirm-lab-scope",action="store_true")
    parser.add_argument("--confirm-v2-stopped",action="store_true")
    args=parser.parse_args()
    try:
        config=plan(args.http_port,args.allow_sudo_id)
        if args.action=="plan":
            print(json.dumps(config,indent=2))
        elif args.action=="seal":
            data=sys.stdin.buffer.read(512*1024+1)
            if len(data)>512*1024:
                raise ValueError("oversized demo execution manifest")
            print(lc.json_bytes(seal(data)).decode())
        elif args.confirm_lab_scope and args.confirm_v2_stopped:
            if args.action=="run":
                run(args.work,config)
            else:
                with lc.lock(args.work/"automated-workload.lock"):
                    idle(args.work)
                    publish(args.work/"v1-demo"/lc.name_token(args.episode))
        else:
            raise ValueError("Live acquisition requires both lab authorization and V2 stopped confirmation")
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as error:
        parser.exit(1,f"{error}\n")


if __name__=="__main__":
    main()

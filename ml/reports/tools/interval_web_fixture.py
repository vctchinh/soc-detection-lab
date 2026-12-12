"""Bounded web fixture for V1 offline evaluation of a controlled lab episode."""

import argparse
import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
from time import monotonic, sleep
from uuid import uuid4

import collect_interval_demo as demo

lc=demo.lc
PORT=18080
REMOTE_ROOT="/home/vanh/SIEM/datasets/v1-interval-web-fixture"
ROOT=Path(REMOTE_ROOT)  # Ubuntu filesystem operations only.
MONTHS=("Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec")
TOOL=f"{demo.REMOTE_REPO}/ml/reports/tools/interval_web_fixture.py"
COLLECTOR=f"{demo.REMOTE_REPO}/ml/v2/src/siem_priority/local_collection.py"
EVE=demo.EVE_SOURCE
MAX_READ=8*1024**2
TTL=100
TOKEN=re.compile(r"^[0-9a-f]{32}$")
# Only paths owned by this fixture are requested, with one request per path.
ROUTES={
    "/": (200,"Demo home"),
    "/fixture/catalog": (200,"Public catalog"),
    "/fixture/guide": (200,"Public guide"),
    "/fixture/retired": (404,"Retired fixture page"),
    "/fixture/reserved": (403,"Reserved fixture page"),
    "/fixture/index": (200,"Public index"),
}


def fixture_plan():
    return {"purpose":"bounded route-discovery exercise on a purpose-built fixture",
            "windows_source":demo.CLIENT,"ubuntu_destination":demo.VM,"port":PORT,
            "steps":[{"method":"GET","path":path,"expected_status":code,
                      "phase":"baseline" if path=="/" else "fixture_route_discovery"}
                     for path,(code,_) in ROUTES.items()],
            "data_root":REMOTE_ROOT,
            "guard":"requires operator lab scope and V2 idle confirmation; shared Windows workload lock",
            "operational_limit":"single connection at a time, no redirects, no arbitrary URLs or ports"}


def scratch(eid):
    name=lc.name_token(eid)
    if not name.startswith("v1-web-"):
        raise ValueError("invalid web fixture episode")
    return ROOT/"fixture-runtime"/name


def apache_access_path():
    return ROOT/"native-logs"/"access.log"


def open_access_log(path):
    fd=os.open(path,os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,0o600)
    return os.fdopen(fd,"ab")


def prepare_access_log():
    path=apache_access_path()
    path.parent.mkdir(mode=0o700,exist_ok=True)
    with open_access_log(path):
        pass
    return path


def append_access_log(path, event, request_version, response_bytes):
    stamp=datetime.fromisoformat(event["utc"]).astimezone(timezone.utc)
    month=MONTHS[stamp.month-1]
    when=f"{stamp.day:02d}/{month}/{stamp.year}:{stamp:%H:%M:%S} +0000"
    # Only the handler's allowlisted routes and parsed HTTP version reach this log.
    request=f'{event["method"]} {event["path"]} {request_version}'
    record=f'{event["client_ip"]} - - [{when}] "{request}" {event["status"]} {response_bytes} "-" "-"\n'
    with open_access_log(path) as log:
        log.write(record.encode("ascii"))


class FixtureHTTP(HTTPServer):
    timeout=.5

    def verify_request(self, request, address):
        return address[0]==demo.CLIENT

    def get_request(self):
        conn,addr=super().get_request()
        conn.settimeout(3)
        return conn,addr


class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"

    def log_message(self, *_):
        return

    def do_GET(self):
        token=self.headers.get("X-Lab-Request","")
        if self.path not in ROUTES or not TOKEN.fullmatch(token) or token in self.server.tokens:
            self.send_error(400)
            return
        if len(self.server.tokens)>=len(ROUTES):
            self.send_error(429)
            return
        self.server.tokens.add(token)
        status,note=ROUTES[self.path]
        body=(note+"\n").encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type","text/plain; charset=ascii")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Connection","close")
        self.send_header("X-Lab-Request",token)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        event={"utc":lc.now(),"token":token,"client_ip":self.client_address[0],"client_port":self.client_address[1],
               "server_ip":demo.VM,"server_port":PORT,"method":"GET","path":self.path,"status":status,
               "response_sha256":lc.checksum(body)}
        with self.server.log_path.open("ab") as f:
            f.write(lc.json_bytes(event)+b"\n")
            f.flush()
            os.fsync(f.fileno())
        access_path=getattr(self.server,"apache_access_path",None)
        if access_path is not None:
            append_access_log(access_path,event,self.request_version,len(body))


def serve(eid, apache_access_log=False):
    access_path=prepare_access_log() if apache_access_log else None
    work=scratch(eid)
    work.mkdir(parents=True,mode=0o700,exist_ok=False)
    log=work/"fixture-http.jsonl"
    lc.exclusive(log,b"")
    with FixtureHTTP((demo.VM,PORT),Handler) as server:
        server.tokens=set()
        server.log_path=log
        server.apache_access_path=access_path
        ready={"episode_id":eid,"utc":lc.now(),"host":demo.VM,"port":PORT}
        if access_path is not None:
            ready["apache_access_log"]=str(access_path)
        lc.write_doc(work/"ready.json",ready)
        deadline=monotonic()+TTL
        while monotonic()<deadline and not (work/"stop").exists():
            server.handle_request()
    lc.write_doc(work/"stopped.json",{"episode_id":eid,"utc":lc.now()})


def start(eid, apache_access_log=False):
    work=scratch(eid)
    if work.exists():
        raise ValueError("episode already exists")
    args=[sys.executable,"-B",str(Path(__file__).resolve()),"serve","--episode",eid,
          "--confirm-lab-scope","--confirm-v2-stopped"]
    if apache_access_log:
        args.append("--apache-access-log")
    with open(os.devnull,"wb") as sink:
        child=subprocess.Popen(args,
                                stdin=subprocess.DEVNULL,stdout=sink,stderr=sink,start_new_session=True)
    deadline=monotonic()+7
    while monotonic()<deadline:
        if (work/"ready.json").is_file():
            return lc.decode((work/"ready.json").read_bytes())
        if child.poll() is not None:
            break
        sleep(.1)
    if child.poll() is None:
        child.terminate()
    raise ValueError("fixture cannot bind the approved VM address/port")


def stop(eid):
    work=scratch(eid)
    if not (work/"ready.json").is_file():
        raise ValueError("fixture episode was never ready")
    if not (work/"stop").exists():
        try:
            lc.exclusive(work/"stop",b"")
        except FileExistsError:
            pass
    deadline=monotonic()+6
    while monotonic()<deadline:
        if (work/"stopped.json").is_file():
            return lc.decode((work/"stopped.json").read_bytes())
        sleep(.15)
    raise ValueError("fixture did not acknowledge stop")


def run_requests(eid, timeline):
    for step in fixture_plan()["steps"]:
        token=uuid4().hex
        event={"episode_id":eid,"token":token,"step":step,"start_utc":lc.now()}
        conn=http.client.HTTPConnection(demo.VM,PORT,timeout=3,source_address=(demo.CLIENT,0))
        try:
            conn.connect()
            local,port=conn.sock.getsockname()
            remote,remote_port=conn.sock.getpeername()
            if (local,remote,remote_port)!=(demo.CLIENT,demo.VM,PORT):
                raise ValueError("socket did not use the approved lab endpoints")
            event["client_port"]=port
            conn.request("GET",step["path"],headers={"X-Lab-Request":token,"Connection":"close"})
            with conn.getresponse() as reply:
                event["status"]=reply.status
                event["echo_matches"]=reply.getheader("X-Lab-Request")==token
                body=reply.read(256)
                event["response_sha256"]=lc.checksum(body)
            if not event["echo_matches"] or event["status"]!=step["expected_status"]:
                raise ValueError("unexpected fixture response")
        except (OSError,ValueError,http.client.HTTPException) as error:
            event["error"]=str(error)
        finally:
            conn.close()
            event["end_utc"]=lc.now()
            with timeline.open("ab") as f:
                f.write(lc.json_bytes(event)+b"\n")
                f.flush()
                os.fsync(f.fileno())
        if event.get("error"):
            return False
        sleep(1.25)
    return True


def remote(command,eid=None,authorization=False,data=b"",apache_access_log=False):
    args=["python3","-B",TOOL,command]
    if eid:
        args+=["--episode",eid]
    if authorization:
        args+=["--confirm-lab-scope","--confirm-v2-stopped"]
    if apache_access_log:
        args.append("--apache-access-log")
    return lc.decode(demo.ssh(shlex.join(args),data,timeout=40))


def push(folder):
    spool=folder/"spool"
    frame=lc.decode((folder/"execution.json").read_bytes())
    if not lc.status(spool)["finalized_at_utc"]:
        lc.finalize(spool,lc.build_source(spool),30,64*1024**2)
    transfer=lc.SSHTransport(demo.PEER,COLLECTOR,REMOTE_ROOT)
    if not lc.push_pending(spool,transfer)["published"]:
        raise ValueError("Manager acquisition did not finish upload")
    frame_bytes=lc.json_bytes(frame)
    reply=remote("seal",frame["episode_id"],data=frame_bytes)
    if reply["execution_sha256"]!=lc.checksum(frame_bytes):
        raise ValueError("publication receipt mismatch")
    print(json.dumps(reply,indent=2))
    evaluation=shlex.join(["env",f"PYTHONPATH={demo.REMOTE_REPO}/ml/src","OPENBLAS_NUM_THREADS=1","OMP_NUM_THREADS=1",
                           f"{demo.REMOTE_REPO}/.venv/bin/python","-B",
                           f"{demo.REMOTE_REPO}/ml/reports/tools/evaluate_interval_web_fixture.py",frame["episode_id"]])
    print(demo.ssh(evaluation,timeout=90).decode().strip())


def collect(work, apache_access_log=False):
    with lc.lock(work/"automated-workload.lock"):
        demo.idle(work)
        topo=demo.ssh("printf '%s\\n' \"$SSH_CONNECTION\"").decode().split()
        if len(topo)!=4 or topo[0]!=demo.CLIENT or topo[2:]!=[demo.VM,"22"]:
            raise ValueError("authenticated SSH did not use the approved lab topology")
        manager=demo.source_facts(["docker","exec","wazuh-manager","/var/ossec/bin/wazuh-control","info"])
        version=next((x.split("=",1)[1].strip('"') for x in manager.splitlines() if x.startswith("WAZUH_VERSION=")),None)
        if not version:
            raise ValueError("Wazuh Manager version unavailable")
        facts=lc.decode(demo.ssh(shlex.join(["python3",f"{demo.REMOTE_REPO}/ml/v2/tools/lab_workload_ubuntu.py","facts"])))
        eid=f"v1-web-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{uuid4().hex[:8]}"
        folder=work/"v1-web"/eid
        folder.mkdir(parents=True,exist_ok=False)
        print(f"Episode {eid} | {folder}",flush=True)
        spool=folder/"spool"
        timeline=folder/"requests.jsonl"
        lc.exclusive(timeline,b"")
        declaration={"manager_version":version,"agent_version":facts["agent_version"],"suricata_version":facts["suricata_version"],
          "ruleset_identity":"; ".join(f"{v}  {k}" for k,v in sorted(facts["ruleset_sha256"].items())),
          "fim_configuration_identity":"unknown","scenario":"Controlled V1 web route discovery on fixture",
          "independence_group":eid,"role":"evaluation","intended_split":"evaluation"}
        lc.initialize(spool,eid,declaration,lc.DEFAULT_SOURCE,"wazuh-manager","end")
        phase="failed"
        ready=None
        evidence_errors=[]
        with ThreadPoolExecutor(max_workers=1) as pool:
            collector=pool.submit(lc.collect,spool,lc.build_source(spool),2,64*1024**2)
            try:
                deadline=monotonic()+30
                while not lc.status(spool)["last_source_read_utc"]:
                    if collector.done():
                        collector.result()
                        raise ValueError("Manager collector stopped")
                    if monotonic()>=deadline:
                        raise ValueError("Manager source is not ready")
                    sleep(.25)
                ready=remote("start",eid,authorization=True,apache_access_log=apache_access_log)
                if ready["episode_id"]!=eid or ready["host"]!=demo.VM or ready["port"]!=PORT:
                    raise ValueError("fixture violated planned lab scope")
                if apache_access_log and ready.get("apache_access_log")!=f"{REMOTE_ROOT}/native-logs/access.log":
                    raise ValueError("fixture did not enable the declared Apache access log")
                phase="completed" if run_requests(eid,timeline) else "partial"
                sleep(15)
            except KeyboardInterrupt:
                phase="interrupted"
            except (OSError,ValueError,subprocess.SubprocessError) as error:
                evidence_errors.append(str(error))
            finally:
                if ready:
                    try:
                        remote("stop",eid,authorization=True)
                    except (OSError,ValueError,subprocess.SubprocessError) as error:
                        evidence_errors.append(str(error))
                lc.request_stop(spool)
            collector.result()
        frame={"episode_id":eid,"status":phase,"errors":evidence_errors,"plan":fixture_plan(),
               "fixture_ready":ready,"timeline":timeline.read_text(encoding="utf-8")}
        lc.write_doc(folder/"execution.json",frame)
        push(folder)


def http_transaction_key(item):
    http=lc.object_value(item.get("http"))
    endpoints=frozenset(((item.get("src_ip"),str(item.get("src_port"))),
                         (item.get("dest_ip"),str(item.get("dest_port")))))
    return (endpoints,int(Decimal(str(item["flow_id"]))),str(item["tx_id"]),
            http.get("url"),http.get("http_method"),str(http.get("status")))


def index_eve(matched,line,item):
    try:
        if item.get("event_type")=="alert":
            matched.setdefault(("alert",demo.wire(item)),[]).append(line)
        elif item.get("event_type")=="http" and item.get("src_ip")==demo.CLIENT and (
                item.get("dest_ip")==demo.VM and str(item.get("dest_port"))==str(PORT)):
            matched.setdefault(("http",http_transaction_key(item)),[]).append(line)
    except (ValueError,KeyError,TypeError,ArithmeticError):
        pass


def exact_eve(lo,hi,dest):
    matched={}
    bracket=[False,False]
    with dest.open("xb") as out:
        if not EVE.is_file():
            return matched,False
        with EVE.open("rb") as f:
            f.seek(0,2)
            limit=f.tell()
            start_offset=max(0,limit-MAX_READ)
            f.seek(start_offset)
            if start_offset:
                f.readline()
            count=0
            while f.tell()<limit:
                line=f.readline(limit-f.tell())
                if not line.endswith(b"\n"):
                    break
                try:
                    item=lc.decode(line)
                    at=lc.clock(item.get("timestamp"))
                except ValueError:
                    continue
                bracket[0]|=at<=lo
                bracket[1]|=at>=hi
                endpoints={item.get("src_ip"),item.get("dest_ip")}
                if (not lo<=at<=hi or endpoints!={demo.VM,demo.CLIENT}
                        or str(PORT) not in (str(item.get("dest_port")),str(item.get("src_port")))):
                    continue
                out.write(line)
                count+=1
                index_eve(matched,count,item)
    return matched,all(bracket)


def verify_requests(frame,access):
    config=fixture_plan()["steps"]
    events=[lc.decode(line) for line in frame["timeline"].encode().splitlines()]
    by_token={entry["token"]:(i,entry) for i,entry in enumerate(access,1)}
    if len(by_token)!=len(access):
        raise ValueError("reused fixture request token")
    if len(events)>len(config):
        raise ValueError("too many client requests")
    proof={}
    for index,event in enumerate(events):
        if event["step"]!=config[index] or event["episode_id"]!=frame["episode_id"]:
            raise ValueError("request deviated from the predeclared fixture sequence")
        if event.get("error") or event["token"] not in by_token:
            continue
        i,seen=by_token[event["token"]]
        # Windows and Ubuntu wall clocks can disagree. Require exact socket, request and response identity too.
        at=lc.clock(seen["utc"])
        if (event.get("echo_matches") is not True or seen["client_port"]!=event.get("client_port")
                or seen["client_ip"]!=demo.CLIENT or seen["server_ip"]!=demo.VM or seen["server_port"]!=PORT
                or seen["method"]!="GET" or seen["path"]!=event["step"]["path"]
                or seen["response_sha256"]!=event.get("response_sha256")
                or seen["status"]!=event.get("status") or seen["status"]!=event["step"]["expected_status"]
                or not lc.clock(event["start_utc"])-timedelta(seconds=5)<=at
                <=lc.clock(event["end_utc"])+timedelta(seconds=5)):
            continue
        key=seen["client_port"],seen["path"]
        if key in proof:
            raise ValueError("ambiguous fixture endpoint witness")
        proof[key]=(i,index+1,seen,event["step"]["phase"])
    return proof


def label(document,raw_eve,proof):
    fields=lc.object_value(document.get("data"))
    refs=[]
    http_refs=[]
    if fields.get("event_type")=="alert":
        try:
            refs=raw_eve.get(("alert",demo.wire(fields)),[])
            http_refs=raw_eve.get(("http",http_transaction_key(fields)),[])
        except (ValueError,KeyError,TypeError,ArithmeticError):
            pass
    http=lc.object_value(fields.get("http"))
    forward=fields.get("src_ip")==demo.CLIENT and fields.get("dest_ip")==demo.VM and str(fields.get("dest_port"))==str(PORT)
    reverse=fields.get("src_ip")==demo.VM and fields.get("dest_ip")==demo.CLIENT and str(fields.get("src_port"))==str(PORT)
    request_port=str(fields.get("src_port" if forward else "dest_port",""))
    match=proof.get((int(request_port),http.get("url"))) if request_port.isdigit() else None
    if (len(refs)!=1 or len(http_refs)!=1 or not match or not (forward or reverse) or http.get("http_method")!="GET"):
        return "ambiguous","","","",refs,http_refs
    source_line,client_line,seen,phase=match
    if (str(http.get("status"))!=str(seen["status"]) or
            abs((lc.clock(fields["timestamp"])-lc.clock(seen["utc"])).total_seconds())>5):
        return "ambiguous","","","",refs,http_refs
    if phase=="baseline":
        return "benign","",source_line,client_line,refs,http_refs
    if sum(item[3]=="fixture_route_discovery" for item in proof.values())>=3:
        return "verified_in_taxonomy","web_recon",source_line,client_line,refs,http_refs
    return "ambiguous","",source_line,client_line,refs,http_refs


def seal(eid, frame_bytes):
    frame=lc.decode(frame_bytes)
    if frame["episode_id"]!=eid or frame["plan"]!=fixture_plan():
        raise ValueError("execution manifest does not match the fixture plan")
    server_root=scratch(eid)
    if not (server_root/"stopped.json").is_file():
        raise ValueError("fixture must be stopped before sealing evidence")
    access_file=server_root/"fixture-http.jsonl"
    access=access_file.read_bytes()
    if len(access)>64*1024:
        raise ValueError("unexpectedly large fixture log")
    proof=verify_requests(frame,[lc.decode(line) for line in access.splitlines()])
    acquisition=ROOT/"acquisitions"/eid
    meta,stats,_=lc.validate_published(acquisition)
    if meta["declaration"]["role"]!="evaluation" or meta["declaration"]["independence_group"]!=eid:
        raise ValueError("unexpected Manager acquisition role or episode")
    lo,hi=map(lc.clock,(meta["start_utc"],meta["end_utc"]))
    root=ROOT/"manifests"
    root.mkdir(mode=0o700,exist_ok=True)
    dest=root/f"{eid}.evidence"
    frame_sha=lc.checksum(frame_bytes)
    manifest_sha=lc.file_sha(acquisition/"SHA256SUMS")
    with lc.lock(root/f".{eid}.lock"):
        if dest.exists():
            receipt=lc.decode((dest/"receipt.json").read_bytes())
            if (receipt["execution_sha256"]!=frame_sha or receipt["manager_manifest_sha256"]!=manifest_sha or
                    any(lc.file_sha(dest/name)!=sha for name,sha in receipt["files_sha256"].items())):
                raise ValueError("published fixture evidence changed")
            return receipt
        with TemporaryDirectory(dir=root) as tmp:
            stage=Path(tmp)/"complete"
            stage.mkdir(mode=0o700)
            lc.write_doc(stage/"execution.json",frame)
            lc.exclusive(stage/"fixture-http.jsonl",access)
            matched,brackets=exact_eve(lo-timedelta(seconds=3),hi+timedelta(seconds=3),stage/"eve-fixture.jsonl")
            counts={"verified_in_taxonomy":0,"benign":0,"ambiguous":0}
            with ((stage/"ground_truth.csv").open("x",newline="",encoding="utf-8") as t,
                  (acquisition/"alerts.jsonl").open("rb") as stream):
                writer=csv.writer(t)
                writer.writerow(("alert_id","manager_line","label_status","ground_truth_label","fixture_line","request_line",
                                 "eve_lines","eve_http_lines","review_status"))
                for i,line in enumerate(stream,1):
                    document,_=lc.alert(line)
                    status,c,a,b,refs,http_refs=label(document,matched,proof)
                    counts[status]+=1
                    writer.writerow((document["id"],i,status,c,a,b,",".join(map(str,refs)),
                                     ",".join(map(str,http_refs)),"source_adjudication_pending_operator_review"))
            receipt={"episode_id":eid,"execution_sha256":frame_sha,"manager_manifest_sha256":manifest_sha,
                     "alert_count":meta["event_count"],"collection_gaps":stats["gap_count"],"execution_status":frame["status"],
                     "observed_fixture_requests":len(access.splitlines()),"correlated_fixture_requests":len(proof),
                     "eve_time_bracketed":brackets,"labels":counts,
                     "files_sha256":{p.name:lc.file_sha(p) for p in stage.iterdir()}}
            lc.write_doc(stage/"receipt.json",receipt)
            lc.sync_dir(stage)
            stage.rename(dest)
            lc.sync_dir(root)
    return receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("plan","run","finish","start","serve","stop","seal","prepare-access-log"))
    parser.add_argument("--episode")
    parser.add_argument("--work",type=Path,default=Path(__file__).resolve().parent)
    parser.add_argument("--confirm-lab-scope",action="store_true")
    parser.add_argument("--confirm-v2-stopped",action="store_true")
    parser.add_argument("--apache-access-log",action="store_true")
    args=parser.parse_args()
    try:
        if args.apache_access_log and args.action not in {"run","start","serve"}:
            raise ValueError("--apache-access-log requires run, start or serve")
        if args.action=="prepare-access-log":
            print(prepare_access_log())
            return
        if args.action=="plan":
            print(json.dumps(fixture_plan(),indent=2))
            return
        if args.action=="seal":
            data=sys.stdin.buffer.read(256*1024+1)
            if len(data)>256*1024:
                raise ValueError("execution manifest exceeds limit")
            print(lc.json_bytes(seal(lc.name_token(args.episode),data)).decode("ascii"))
            return
        if not (args.confirm_lab_scope and args.confirm_v2_stopped):
            raise ValueError("operator confirmation of lab scope and V2 stop required")
        if args.action=="run":
            collect(args.work,args.apache_access_log)
        elif args.action=="finish":
            with lc.lock(args.work/"automated-workload.lock"):
                demo.idle(args.work)
                eid=lc.name_token(args.episode)
                remote("stop",eid,authorization=True)
                push(args.work/"v1-web"/eid)
        elif args.action=="stop":
            print(lc.json_bytes(stop(lc.name_token(args.episode))).decode("ascii"))
        else:
            result={"start":start,"serve":serve}[args.action](lc.name_token(args.episode),args.apache_access_log)
            if result is not None:
                print(lc.json_bytes(result).decode("ascii"))
    except (OSError,ValueError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError) as error:
        parser.exit(1,f"{error}\n")


if __name__=="__main__":
    main()

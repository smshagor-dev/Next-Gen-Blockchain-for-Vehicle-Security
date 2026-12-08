"""SUMO-derived mobility workloads carried through actual authenticated OmniGuard TCP.

SUMO supplies positions; an explicitly synthetic application delivery model supplies
loss and delay. Virtual freshness time is shared across policies; measured RTT
is real local TCP elapsed time, not wireless latency. No PHY/MAC claim.
"""
import argparse
import csv
import hashlib
import json
import os
import platform
import random
import statistics
import subprocess
import time
import xml.etree.ElementTree as ET
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from dirna import IdentityReplayCache
from sync_protocol import SyncServer, MessageType
from experiments.jnsm.network_coordination import make_client, vehicle_secret, SHARED
from experiments.jnsm.authorized_validators import keys_for, EPOCH
from tests.test_tvt_dirna_transport import envelope

WINDOW = 5
CAPACITY = 256
SIZES = (12, 24, 48)
SEEDS = (104729, 130363, 155921)

def run_command(args, log):
    completed = subprocess.run(args, text=True, capture_output=True, check=True)
    log.write_text(completed.stdout + completed.stderr)

def make_mobility(root, n, seed, ids):
    root.mkdir(parents=True, exist_ok=True)
    (root/"nodes.xml").write_text('<nodes><node id="a" x="0" y="0"/><node id="b" x="3000" y="0"/></nodes>')
    (root/"edges.xml").write_text('<edges><edge id="road" from="a" to="b" numLanes="2" speed="27.8"/></edges>')
    run_command(["netconvert","--node-files",str(root/"nodes.xml"),"--edge-files",str(root/"edges.xml"),
                 "--output-file",str(root/"road.net.xml")],root/"netconvert.log")
    routes = ET.Element("routes")
    ET.SubElement(routes,"vType",id="car",accel="2.6",decel="4.5",sigma="0.5",
                  length="5",minGap="2.5",maxSpeed="30")
    ET.SubElement(routes,"route",id="corridor",edges="road")
    for i, ident in enumerate(ids):
        ET.SubElement(routes,"vehicle",id=ident,type="car",route="corridor",
                      depart=str(i*0.8),departLane="free",departSpeed="max")
    ET.ElementTree(routes).write(root/"routes.xml",encoding="unicode")
    run_command(["sumo","--net-file",str(root/"road.net.xml"),"--route-files",str(root/"routes.xml"),
                 "--seed",str(seed),"--begin","0","--end","160","--step-length","1",
                 "--fcd-output",str(root/"fcd.xml"),"--no-step-log","true",
                 "--duration-log.disable","true"],root/"sumo.log")
    frames=[]
    for step in ET.parse(root/"fcd.xml").getroot().findall("timestep"):
        t=float(step.attrib["time"])
        for v in step.findall("vehicle"):
            x=float(v.attrib["x"])
            if 300<=x<=1800:
                frames.append((t,v.attrib["id"],x,float(v.attrib["speed"])))
    if not frames or len({v for _,v,_,_ in frames})!=n:
        raise AssertionError("mobility trace incomplete")
    return frames

def make_events(frames, ids, seed, stress):
    rng=random.Random(seed+7919)
    coalition=set(random.Random(seed+2).sample(ids,max(1,len(ids)//5))) if stress else set()
    events=[]; serial=0
    def add(t, ident, nonce, stamp, kind):
        nonlocal serial
        serial+=1
        if rng.random()<0.10:
            events.append((t,serial,ident,nonce,stamp,kind,False))
        else:
            events.append((t+rng.uniform(.005,.080),serial,ident,nonce,stamp,kind,True))
    for t,ident,x,speed in frames:
        if ident in coalition:
            for j in range(8):
                nonce=hashlib.sha256(f"{seed}:{ident}:{t}:{j}".encode()).hexdigest()[:32]
                add(t+j*.001,ident,nonce,t+WINDOW-.1,"stress")
                if j==0:
                    add(t+1,ident,nonce,t+WINDOW-.1,"repeat")
        else:
            nonce=hashlib.sha256(f"{seed}:{ident}:{t}:honest".encode()).hexdigest()[:32]
            add(t,ident,nonce,t,"honest")
            if rng.random()<.2:
                add(t+1,ident,nonce,t,"repeat")
    return sorted(events),len(coalition)

def trial(n, seed, stress, events, coalition, keys, reserve):
    ids=sorted(keys)
    base=time.time_ns()//1000
    clock=[base]
    cache=IdentityReplayCache(ids,CAPACITY,WINDOW,reserve,clock=lambda:clock[0])
    settings={"SMARTCAR_CONSENSUS_EPOCH":str(EPOCH),"SMARTCAR_SYNC_REPLAY_WINDOW_SEC":str(WINDOW),
              "SMARTCAR_SYNC_QUORUM_STATE_DB":""}
    counts={k:0 for k in ("honest_offered","honest_delivered","honest_accepted",
                          "stress_delivered","stress_accepted","repeat_delivered",
                          "repeat_accepted","accepted_live_repeat","capacity_rejects","requests")}
    timings=[]; accepted={}
    with patch.dict(os.environ,settings):
        server=SyncServer(host="127.0.0.1",shared_key=SHARED,authority_registry=keys,
                          validator_ids=ids,vehicle_key_registry={v:vehicle_secret(v) for v in ids},
                          dirna_cache=cache)
        server.port=0
        server.start()
        try:
            port=server._sock.getsockname()[1]
            with ExitStack() as stack:
                clients={}
                for ident in ids:
                    client=make_client(port,ident,keys[ident])
                    stack.callback(client.disconnect)
                    if not client.connect():
                        raise AssertionError("actual handshake failed: "+ident)
                    clients[ident]=client
                for arrival,serial,ident,nonce,stamp,kind,deliver in events:
                    if kind=="honest": counts["honest_offered"]+=1
                    if not deliver: continue
                    counts[kind+"_delivered"]+=1
                    clock[0]=base+round(arrival*1e6)
                    stamp_us=base+round(stamp*1e6)
                    ts=datetime.fromtimestamp(stamp_us/1e6,timezone.utc).isoformat()
                    raw=envelope(clients[ident],nonce,ts)
                    start=time.perf_counter_ns()
                    reply=clients[ident]._send_recv(raw)
                    timings.append((time.perf_counter_ns()-start)/1e6)
                    counts["requests"]+=1
                    if not reply: raise AssertionError("missing TCP response")
                    if reply.get("type")==MessageType.PONG:
                        counts[kind+"_accepted"]+=1
                        key=(ident,nonce)
                        if key in accepted and clock[0]<=accepted[key]+WINDOW*1_000_000:
                            counts["accepted_live_repeat"]+=1
                        accepted[key]=stamp_us
                    elif reply.get("payload",{}).get("reason")!="AUTHENTICATION_FAILED":
                        raise AssertionError("unexpected response: "+repr(reply))
        finally:
            server.stop()
    counts["capacity_rejects"]=cache.stats["capacity"]
    if counts["accepted_live_repeat"] or len(cache.entries)>CAPACITY:
        raise AssertionError("replay or storage invariant failure")
    if not counts["honest_delivered"]: raise AssertionError("empty honest workload")
    return dict(n=n,seed=seed,stress=int(stress),coalition=coalition,reserve=reserve,
                policy="reserved" if reserve else "shared_exact",**counts,
                admission=counts["honest_accepted"]/counts["honest_delivered"],
                median_rtt_ms=statistics.median(timings),
                p95_rtt_ms=sorted(timings)[min(len(timings)-1,int(.95*len(timings)))],
                final_entries=len(cache.entries))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args(); root=args.out;root.mkdir(parents=True,exist_ok=True)
    run_command(["sumo","--version"],root/"sumo-version.txt")
    rows=[]
    for n in SIZES:
        keys=keys_for(n); ids=sorted(keys)
        for seed in SEEDS:
            frames=make_mobility(root/f"mobility-{n}-{seed}",n,seed,ids)
            for stress in (False,True):
                events,coalition=make_events(frames,ids,seed,stress)
                trace=root/f"events-{n}-{seed}-{int(stress)}.csv"
                with trace.open("w",newline="") as f:
                    writer=csv.writer(f);writer.writerow(("arrival_s","serial","identity","nonce","stamp_s","kind","delivered"));writer.writerows(events)
                for reserve in (0,CAPACITY//(2*n)):
                    row=trial(n,seed,stress,events,coalition,keys,reserve)
                    rows.append(row);print(json.dumps(row),flush=True)
                    with (root/"trials.csv").open("w",newline="") as f:
                        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    assert len(rows)==36
    (root/"environment.json").write_text(json.dumps({"python":platform.python_version(),"platform":platform.platform(),"window":WINDOW,"capacity":CAPACITY,"seeds":SEEDS,"delivery_model":"10% independent omission, uniform 5-80 ms application delay; actual TCP on loopback; virtual arrival clock"},indent=2))
if __name__=="__main__":
    main()

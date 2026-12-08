"""Matched policy replay of application and actual ns-3 OCB receive traces."""
import argparse,csv,hashlib,json,random,statistics,time
from pathlib import Path
from datetime import datetime,timezone
from collections import Counter
from dirna import IdentityReplayCache,AdaptiveIdentityReplayCache
SEEDS=(101,211,307,401,503)
W=5
def stamp(us):
    return datetime.fromtimestamp(us/1e6,timezone.utc).isoformat()
def read(path):
    with path.open() as f:return list(csv.DictReader(f))
def write(path,rows):
    if not rows:return
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def synth(n,seed,mode):
    rng=random.Random(seed); tx=[];rx=[]; serial=0
    for i in range(1,n+1):
        bad=mode=='stress' and (i+seed)%5==0
        hz=8 if bad else (8 if mode=='heterogeneous' and (i+seed)%5==0 else 2)
        t=1+rng.random()/hz;j=0
        while t<11:
            sent=round(t*1e6);ts=sent+(4_900_000 if bad else 0)
            for repeat in (False,True) if j%5==0 else (False,):
                serial+=1;s=sent+(700_000 if repeat else 0)
                row=dict(tx=serial,identity=i,nonce=j,stamp_us=ts,kind='repeat' if repeat else 'stress' if bad else 'honest',send_us=s,queued=1)
                tx.append(row)
                if rng.random()>=.1:rx.append({k:row[k] for k in ('tx','identity','nonce','stamp_us','kind')}|dict(arrival_us=s+rng.randint(5000,80000)))
            t+=1/hz;j+=1
    return tx,rx
def verify_trace(tx,rx,n):
    offered={int(r['tx']):r for r in tx}
    if len(offered)!=len(tx):raise AssertionError('duplicate send id')
    seen=set()
    for r in rx:
        i=int(r['tx']);s=offered[i]
        assert i not in seen and int(s['queued'])==1 and int(r['arrival_us'])>=int(s['send_us'])
        assert all(str(r[k])==str(s[k]) for k in ('identity','nonce','stamp_us','kind'))
        assert 1<=int(r['identity'])<=n
        seen.add(i)
    return offered
class SequenceWindow:
    """64-position authenticated sequence-window abstraction (different wire assumption)."""
    def __init__(self):self.states={}
    def admit(self,i,seq,t,a):
        if abs(t-a)>W*1_000_000:return 'invalid'
        high,bits=self.states.get(i,(-1,0))
        if seq>high:
            bits=((bits<<(seq-high))|1)&((1<<64)-1) if seq-high<64 else 1
            self.states[i]=(seq,bits);return 'accepted'
        delta=high-seq
        if delta>=64:return 'old_sequence'
        if bits&(1<<delta):return 'duplicate'
        self.states[i]=(high,bits|(1<<delta));return 'accepted'
def trial(n,seed,mode,source,tx,rx,policy):
    offered=verify_trace(tx,rx,n)
    ids=[str(i) for i in range(1,n+1)]
    C=8*n;reserve=0 if policy=='shared' else 4
    clock=[0]
    cache=(AdaptiveIdentityReplayCache if policy=='adaptive' else IdentityReplayCache)(ids,C,W,reserve,clock=lambda:clock[0]) if policy!='sequence' else SequenceWindow()
    counts=Counter();seen={};peak=0;lat=[];delays=[]
    for r in sorted(rx,key=lambda r:(int(r['arrival_us']),int(r['tx']))):
        kind=r['kind'];i=str(r['identity']);j=int(r['nonce']);t=int(r['stamp_us']);a=int(r['arrival_us']);clock[0]=a
        counts[kind+'_rx']+=1
        if kind=='honest':delays.append((a-int(offered[int(r['tx'])]['send_us']))/1000)
        start=time.perf_counter_ns()
        decision=cache.admit(i,j,t,a) if policy=='sequence' else cache.admit(i,f'{j:032x}',stamp(t))
        lat.append(time.perf_counter_ns()-start)
        counts[decision]+=1
        if decision=='accepted':
            counts[kind+'_accepted']+=1
            key=(i,j)
            if key in seen and a<=seen[key]+W*1_000_000:counts['live_reaccepted']+=1
            seen[key]=t
        if policy!='sequence':peak=max(peak,len(cache.entries))
    assert not counts['live_reaccepted']
    if policy!='sequence':
        assert peak<=C and cache.excess<=cache.shared
    hon=sum(r['kind']=='honest' for r in tx)
    assert hon and counts['honest_rx']
    return dict(source=source,n=n,seed=seed,mode=mode,policy=policy,capacity=C if policy!='sequence' else '',
                reserve=reserve if policy!='sequence' else '',tx=len(tx),rx=len(rx),honest_tx=hon,
                honest_rx=counts['honest_rx'],honest_accepted=counts['honest_accepted'],
                network_delivery=counts['honest_rx']/hon,conditional_admission=counts['honest_accepted']/counts['honest_rx'],
                end_to_end_admission=counts['honest_accepted']/hon,live_reaccepted=counts['live_reaccepted'],
                duplicate_rejected=counts['duplicate'],capacity_rejected=counts['capacity'],pressure_rejected=counts['pressure'],
                peak_entries=peak if policy!='sequence' else '',median_receive_delay_ms=statistics.median(delays),
                median_policy_us=statistics.median(lat)/1000)
def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--wireless',type=Path);p.add_argument('--wireless-source',choices=('ns3-80211p-ocb','ns3-80211p-adhoc'),default='ns3-80211p-ocb')
    args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    rows=[]
    if args.wireless:
        for path in sorted(args.wireless.glob('*-tx.csv')):
            n,seed,stress=map(int,path.stem.removesuffix('-tx').split('-'))
            tx=read(path);rx=read(path.with_name(path.name.replace('-tx.csv','-rx.csv')))
            for policy in ('shared','reserved','adaptive','sequence'):
                rows.append(trial(n,seed,'stress' if stress else 'clean',args.wireless_source,tx,rx,policy))
            write(args.out/'trials.csv',rows)
        assert len(rows)==72, len(rows)
    else:
        for n in (48,128,256,500):
            for seed in SEEDS:
                for mode in ('clean','stress','heterogeneous'):
                    tx,rx=synth(n,seed,mode)
                    for policy in ('shared','reserved','adaptive','sequence'):
                        rows.append(trial(n,seed,mode,'synthetic',tx,rx,policy))
                    write(args.out/'trials.csv',rows)
        assert len(rows)==240
    groups={}
    for r in rows:groups.setdefault((r['source'],r['n'],r['mode'],r['seed']),{})[r['policy']]=r
    paired=[]
    for (source,n,mode,seed),g in groups.items():
        assert len(g)==4
        for other in ('shared','reserved','sequence'):
            paired.append(dict(source=source,n=n,mode=mode,seed=seed,baseline=other,
                admission_gain_pp=100*(g['adaptive']['conditional_admission']-g[other]['conditional_admission']),
                end_to_end_gain_pp=100*(g['adaptive']['end_to_end_admission']-g[other]['end_to_end_admission'])))
    write(args.out/'paired.csv',paired)
    print(json.dumps({'trials':len(rows),'unique_traces':len(groups),'policy_evaluated_receives':sum(r['rx'] for r in rows),
                      'live_reaccepted':sum(r['live_reaccepted'] for r in rows)}))
if __name__=='__main__':main()

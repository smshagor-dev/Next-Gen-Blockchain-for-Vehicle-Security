"""Experimental receiver-side, identity-reserved nonce admission (not a V2X standard)."""
from collections import Counter
from datetime import datetime, timezone
import hashlib, heapq, json, os, sqlite3, threading, time

EPOCH = datetime(1970,1,1,tzinfo=timezone.utc)
def timestamp_us(value):
    if not isinstance(value,str) or len(value)>64: raise ValueError('timestamp')
    d=datetime.fromisoformat(value.replace('Z','+00:00'))
    if d.tzinfo is None: raise ValueError('timezone required')
    dt=d.astimezone(timezone.utc)-EPOCH
    return (dt.days*86400+dt.seconds)*1_000_000+dt.microseconds

class Policy:
    def __init__(self, identities, capacity, window_sec, reserve, mode='exact', clock=None):
        self.ids=frozenset(identities)
        if not self.ids or not all(isinstance(i,str) and 0<len(i)<=256 for i in self.ids): raise ValueError('registry')
        if type(capacity) is not int or type(reserve) is not int or type(window_sec) is not int: raise ValueError('integer config')
        if capacity<1 or reserve<0 or reserve*len(self.ids)>capacity or not 1<=window_sec<=3600: raise ValueError('capacity/window')
        if mode not in ('exact','aligned','fixed'): raise ValueError('mode')
        self.capacity=capacity; self.reserve=reserve; self.shared=capacity-reserve*len(self.ids)
        self.window=window_sec*1_000_000; self.mode=mode; self.clock=clock or (lambda:time.time_ns()//1000)
        self.lock=threading.RLock()
        self.config=hashlib.sha256(json.dumps([sorted(self.ids),capacity,window_sec,reserve,mode],separators=(',',':')).encode()).hexdigest()
    def parse(self,i,n,t):
        if i not in self.ids or not isinstance(n,str) or not 16<=len(n)<=128 or not n.isascii() or not n.isalnum(): raise ValueError('identity/nonce')
        return hashlib.sha256(n.encode('ascii')).digest(),timestamp_us(t)
    def expiry(self,a,t):
        return {'exact':t+self.window+1,'aligned':max(a+self.window,t+self.window)+1,'fixed':a+self.window+1}[self.mode]
    def claim(self,i,n,t):
        return self.admit(i,n,t)=='accepted'

class IdentityReplayCache(Policy):
    """One shared cache across server sessions; wall clock high-water, serialized admission."""
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs); self.entries={}; self.heap=[]; self.count=Counter(); self.excess=0; self.high=-1; self.stats=Counter()
    def admit(self,i,n,t):
        try: d,t=self.parse(i,n,t)
        except (ValueError,TypeError,OverflowError): return 'invalid'
        with self.lock:
            a=self.clock()
            if a<self.high: return self._record('clock_rollback')
            self.high=a
            if abs(t-a)>self.window:return self._record('invalid')
            while self.heap and self.heap[0][0]<=a:
                _,key=heapq.heappop(self.heap); del self.entries[key]; j=key[0]
                if self.count[j]>self.reserve:self.excess-=1
                self.count[j]-=1
                if not self.count[j]:del self.count[j]
            key=i,d
            if key in self.entries:return self._record('duplicate')
            if self.count[i]>=self.reserve:
                reason=self._shared_denial(i)
                if reason:return self._record(reason)
            if self.count[i]>=self.reserve:self.excess+=1
            self.count[i]+=1; e=self.expiry(a,t); self.entries[key]=e; heapq.heappush(self.heap,(e,key))
            return self._record('accepted')
    def _shared_denial(self,i):
        return 'capacity' if self.excess>=self.shared else None
    def _record(self,s):self.stats[s]+=1;return s
    def metadata(self):
        with self.lock:return dict(policy='DIRNA_RESEARCH_V1',capacity=self.capacity,reserve=self.reserve,entries=len(self.entries),shared_used=self.excess,counts=dict(self.stats),durable=False)

class DurableIdentityReplayCache(Policy):
    """Experimental SQLite reference; explicit provisioning, no silent reset."""
    def __init__(self,path,*args,provision=False,**kwargs):
        super().__init__(*args,**kwargs)
        from pathlib import Path
        path=Path(path).resolve(); self.path=path
        if provision:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        self.db=sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,isolation_level=None,check_same_thread=False,timeout=10)
        try:
            self.db.execute('PRAGMA journal_mode=WAL');self.db.execute('PRAGMA synchronous=FULL')
            if provision:
                self.db.executescript('BEGIN IMMEDIATE; CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), cfg TEXT NOT NULL, high INTEGER NOT NULL); CREATE TABLE nonce (identity TEXT NOT NULL, digest BLOB NOT NULL, expiry INTEGER NOT NULL, PRIMARY KEY(identity,digest)); CREATE INDEX exp_idx ON nonce(expiry); COMMIT;')
                self.db.execute('INSERT INTO meta VALUES (1,?,-1)',(self.config,))
            row=self.db.execute('SELECT cfg,high FROM meta WHERE id=1').fetchone()
            if not row or row[0]!=self.config:raise ValueError('configuration mismatch/missing state')
            if self.db.execute('PRAGMA quick_check').fetchone()!=('ok',):raise ValueError('database integrity')
            self._validate_counts()
        except BaseException:self.db.close();raise
        self.stats=Counter()
    def _validate_counts(self):
        counts=self.db.execute('SELECT identity, COUNT(*) FROM nonce GROUP BY identity').fetchall()
        if any(i not in self.ids for i,c in counts) or sum(c for i,c in counts)>self.capacity or sum(max(0,c-self.reserve) for i,c in counts)>self.shared:raise ValueError('invalid persisted occupancy')
        return dict(counts)
    def admit(self,i,n,t):
        try:d,t=self.parse(i,n,t)
        except (ValueError,TypeError,OverflowError):return 'invalid'
        with self.lock:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                a=self.clock();cfg,high=self.db.execute('SELECT cfg,high FROM meta WHERE id=1').fetchone()
                if cfg!=self.config:raise ValueError('configuration changed')
                if a<high:s='clock_rollback'
                else:
                    self.db.execute('UPDATE meta SET high=? WHERE id=1',(a,))
                    if abs(t-a)>self.window:s='invalid'
                    else:
                        self.db.execute('DELETE FROM nonce WHERE expiry<=?',(a,))
                        counts=self._validate_counts();count=counts.get(i,0);excess=sum(max(0,c-self.reserve) for c in counts.values())
                        if self.db.execute('SELECT 1 FROM nonce WHERE identity=? AND digest=?',(i,d)).fetchone():s='duplicate'
                        elif count>=self.reserve and excess>=self.shared:s='capacity'
                        else:
                            self.db.execute('INSERT INTO nonce VALUES (?,?,?)',(i,d,self.expiry(a,t)));s='accepted'
                self.db.execute('COMMIT');self.stats[s]+=1;return s
            except BaseException:
                if self.db.in_transaction:self.db.execute('ROLLBACK')
                raise
    def metadata(self):
        with self.lock:return dict(policy='DIRNA_RESEARCH_V1',capacity=self.capacity,reserve=self.reserve,entries=self.db.execute('SELECT COUNT(*) FROM nonce').fetchone()[0],counts=dict(self.stats),durable=True)
    def close(self):
        with self.lock:self.db.close()

class AdaptiveIdentityReplayCache(IdentityReplayCache):
    """Pressure-dependent shared admission; fixed reserved slots and exact expiry.

    No eviction, no reservation reassignment. The additional ceiling only
    applies to prospective shared claims, never previously admitted entries.
    Volatile experimental policy, not the durable SQLite implementation.
    """
    def __init__(self,*args,burst_factor=3,**kwargs):
        super().__init__(*args,**kwargs)
        if self.mode!='exact' or type(burst_factor) is not int or not 0<=burst_factor<=16:
            raise ValueError('adaptive mode/burst factor')
        self.burst_factor=burst_factor
    def _shared_denial(self,i):
        denial=super()._shared_denial(i)
        if denial:return denial
        n=len(self.ids)
        fair=(self.shared+n-1)//n
        headroom=self.shared-self.excess
        limit=fair+(self.burst_factor*headroom)//n
        if max(0,self.count[i]-self.reserve)>=limit:return 'pressure'
        return None
    def metadata(self):
        with self.lock:
            result=super().metadata()
            result.update(policy='DIRNA_ADAPTIVE_RESEARCH_V1',burst_factor=self.burst_factor)
            return result

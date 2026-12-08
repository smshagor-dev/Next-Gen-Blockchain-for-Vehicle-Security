"""Invariant and compatibility tests for adaptive shared admission."""
import random
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from dirna import AdaptiveIdentityReplayCache, IdentityReplayCache

def stamp(us):
    return datetime.fromtimestamp(us/1e6,timezone.utc).isoformat()
class AdaptiveTests(unittest.TestCase):
    def test_isolation_and_no_eviction(self):
        clock=[20_000_000]; ids=['A','B','C','D']
        c=AdaptiveIdentityReplayCache(ids,16,5,2,clock=lambda:clock[0])
        for k in range(40):c.admit('A',f'{k:032x}',stamp(clock[0]))
        self.assertGreater(c.stats['pressure'],0)
        self.assertLess(c.excess,c.shared)
        for i in ids[1:]:
            for k in range(2):self.assertTrue(c.claim(i,f'{k:032x}',stamp(clock[0])))
        self.assertEqual(c.admit('A','0'*32,stamp(clock[0])),'duplicate')
        self.assertLessEqual(len(c.entries),16)
    def test_inclusive_expiry_and_rollback(self):
        clock=[20_000_000]; c=AdaptiveIdentityReplayCache(['A'],8,5,2,clock=lambda:clock[0])
        t=stamp(clock[0]); n='a'*32
        self.assertTrue(c.claim('A',n,t))
        clock[0]+=5_000_000
        self.assertEqual(c.admit('A',n,t),'duplicate')
        clock[0]+=1
        self.assertEqual(c.admit('A',n,t),'invalid')
        clock[0]-=2
        self.assertEqual(c.admit('A','b'*32,stamp(clock[0])),'clock_rollback')
    def test_random_invariants(self):
        ids=[str(i) for i in range(16)];clock=[20_000_000];rng=random.Random(137)
        c=AdaptiveIdentityReplayCache(ids,80,5,2,clock=lambda:clock[0])
        accepted={}
        for k in range(10000):
            clock[0]+=rng.randint(0,10000); i=rng.choice(ids); n=f'{rng.randrange(200):032x}'
            t=clock[0]+rng.randrange(-5_000_000,5_000_001)
            decision=c.admit(i,n,stamp(t))
            if decision=='accepted':
                self.assertTrue((i,n) not in accepted or clock[0]>accepted[i,n]+5_000_000)
                accepted[i,n]=t
            self.assertLessEqual(len(c.entries),80)
            self.assertEqual(c.excess,sum(max(0,v-2) for v in c.count.values()))
            self.assertLessEqual(c.excess,c.shared)
            self.assertEqual(sum(c.count.values()),len(c.entries))
    def test_concurrent_duplicate(self):
        c=AdaptiveIdentityReplayCache(['A','B'],16,5,2,clock=lambda:20_000_000)
        with ThreadPoolExecutor(max_workers=16) as pool:
            result=list(pool.map(lambda _:c.claim('A','x'*32,stamp(20_000_000)),range(256)))
        self.assertEqual(sum(result),1)
    def test_existing_policy_behavior(self):
        c=IdentityReplayCache(['A','B'],8,5,2,clock=lambda:20_000_000)
        self.assertEqual(sum(c.claim('A',f'{k:032x}',stamp(20_000_000)) for k in range(10)),6)
if __name__=='__main__':unittest.main()

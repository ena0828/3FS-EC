from itertools import permutations
from math import lcm
from random import Random
import unittest

from prefix_queue import RepairQueue, requirements
from timed_risk_planner import TimedRiskPlanner


def direct(order, costs, terms, done=0):
    ends = {f:0 for f in range(len(costs)) if done & (1<<f)}
    elapsed = 0
    for f in order:
        elapsed += costs[f]
        ends[f] = elapsed
    return sum(w*max((v for f,v in ends.items() if m & (1<<f)),default=0) for m,w in terms.items())


class QueueTest(unittest.TestCase):
    def test_exhaustive_suffixes_and_two_valid_bounds(self):
        rng = Random(111)
        for n in range(1,8):
            fifo = list(reversed(range(n)))
            costs = [rng.randint(1,15) for _ in fifo]
            terms = {rng.randrange(1<<n):rng.randrange(1,20) for _ in range(20)}
            queue = RepairQueue(costs,fifo)
            for done in (0,(1<<(n-1))-1):
                pending = [f for f in fifo if not done & (1<<f)]
                exact = min(permutations(pending),key=lambda o:direct(o,costs,terms,done))
                optimum = direct(exact,costs,terms,done)
                solved = queue.solve(terms,confirmed=done)
                self.assertEqual(solved["order"],list(exact))
                self.assertEqual(solved["upper"],optimum)
                local = queue.solve(terms,confirmed=done,force_local=True)
                self.assertLessEqual(local["lower"],optimum)
                self.assertLessEqual(optimum,local["upper"])
                self.assertEqual(local["upper"],direct(local["order"],costs,terms,done))

    def test_shared_parent_and_repeated_file(self):
        weights=requirements({(0,1):45,(2,):55,(0,0):2,():125},(0,),3)
        self.assertEqual(weights,{1:49,3:45,4:55})
        self.assertEqual(RepairQueue([20,1,15],[0,1,2]).solve(weights)["order"],[0,1,2])
        uncovered=requirements({(0,1):2,(0,2):1},(1,3),3)
        self.assertEqual(uncovered,{0:8,2:2,4:2})
        self.assertEqual(RepairQueue([2,3,5],[2,1,0]).solve({0:12})["order"],[2,1,0])

    def test_same_snapshot_as_r110_all_permutations(self):
        reference=(2,1,3,0)
        durations={0:16,1:8,2:21,3:5}
        masks=(0,2,8,3,9)
        prior={(1,0):4,(1,1):1,(2,3):3}
        old=TimedRiskPlanner(reference,prior,start_ns=0,scenarios=masks,repair_ns=durations)
        queue=RepairQueue([durations[i] for i in range(4)],reference)
        for j in range(4):
            decision=old.decide(j+1 if j else 0)
            predictions={tuple(row["path"]):row["probability"].as_integer_ratio()
                         for row in decision["predictions"]}
            scale=lcm(*(den for _,den in predictions.values()))
            demand={p:num*(scale//den) for p,(num,den) in predictions.items()}
            weights=requirements(demand,masks,4)
            done=sum(1<<f for f in decision["completed"])
            output=queue.solve(weights,confirmed=done)
            self.assertEqual(output["order"][0],decision["selected"])
            # The legacy score differs by a common additive constant; compare gaps.
            base=decision["candidates"][0]
            base_loss=direct(base["order"],queue.cost,weights,done)
            total_time=sum(durations[f] for f in base["order"])
            for row in decision["candidates"]:
                gap=base_loss-direct(row["order"],queue.cost,weights,done)
                expected=gap*len(row["order"])/(total_time*scale*len(masks))
                self.assertAlmostEqual(row["score"]-base["score"],expected,places=12)
            old.observe(j+1 if j else 0,(2,3))
            old.complete(decision["selected"],j+2)

    def test_invalid_inputs_and_large_queue(self):
        for data in (([0],[0]),([1],[1]),([True],[0])):
            with self.assertRaises(ValueError):
                RepairQueue(*data)
        queue=RepairQueue([1]*16,range(16))
        with self.assertRaises(ValueError):
            queue.solve({1<<16:1})
        with self.assertRaises(ValueError):
            requirements({(16,):1},(0,),16)
        with self.assertRaises(ValueError):
            queue.solve({},confirmed=(1<<16)-1)
        result=queue.solve({0:10,1:2,3:4})
        self.assertEqual(result["method"],"local")
        self.assertEqual(sorted(result["order"]),list(range(16)))
        self.assertLessEqual(result["lower"],result["upper"])


if __name__=="__main__":
    unittest.main()

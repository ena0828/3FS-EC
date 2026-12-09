from itertools import permutations
import unittest

from risk_planner import RiskPlanner, scenario_masks
from timed_risk_planner import TimedRiskPlanner, make_risk_planner


FILES = (3, 0, 1, 2)
HISTORY = {(3, 0): 6, (2,): 10, (1, 1): 4}
MASKS = scenario_masks("SFSF", [1])


def planner(costs, history=HISTORY, masks=MASKS):
    return TimedRiskPlanner(FILES, history, scenarios=masks, start_ns=0, repair_ns=costs)


def depth(path, available):
    for i, f in enumerate(path):
        if not available & (1 << f):
            return i
    return len(path)


def enumerate_area(order, completed, forecasts, costs):
    def utility(done):
        return sum(row["probability"]*depth(row["path"],mask|done)
                   for row in forecasts for mask in MASKS)/len(MASKS)
    done = sum(1<<f for f in completed)
    initial = utility(done)
    area = 0
    for f in order:
        area += costs[f] * utility(done)
        done |= 1<<f
    return area * len(order)/sum(costs[f] for f in order) - initial


class TimedRiskTest(unittest.TestCase):
    def test_independent_enumeration_and_scale_at_all_boundaries(self):
        costs = {3:17,0:3,1:11,2:9}
        agents = [planner({f:ns*scale for f,ns in costs.items()}) for scale in (1,10**9)]
        for j in range(4):
            now = 10*j
            decision, scaled = [a.decide(now) for a in agents]
            self.assertEqual(decision, scaled)
            remaining = [f for f in FILES if f not in decision["completed"]]
            orders = list(permutations(remaining))
            scores = [enumerate_area(perm, decision["completed"],decision["predictions"],costs) for perm in orders]
            self.assertEqual(len(decision["candidates"]),len(orders))
            for want, actual in zip(scores, decision["candidates"]):
                self.assertAlmostEqual(actual["score"],want,places=12)
            best = next(p for p,s in zip(orders,scores) if max(scores)-s<=1e-12)
            self.assertEqual(tuple(decision["order"]),best)
            for a in agents:
                a.observe(now, (1,3))
                a.complete(decision["selected"], now+10)

    def test_equal_cost_and_fallback_exactly_match_parent(self):
        for masks in (MASKS, (15,), (0,)):
            old = RiskPlanner(FILES,HISTORY,start_ns=0,scenarios=masks)
            fallback = make_risk_planner(FILES,HISTORY,start_ns=0,scenarios=masks)
            timed = planner(dict.fromkeys(FILES,7),masks=masks)
            for i in range(4):
                result = old.decide(2*i)
                self.assertEqual(result, timed.decide(2*i))
                self.assertEqual(result, fallback.decide(2*i))
                for p in (old,fallback,timed):
                    p.observe(2*i, (2,3))
                    p.complete(result["selected"],2*i+2)

    def test_longer_file_can_lose_first_priority(self):
        history = {(3,):100, (0,):85, (1,):3, (2,):1}
        plain = planner(dict.fromkeys(FILES,1),history,(0,))
        long = planner({3:9,0:1,1:1,2:1},history,(0,))
        self.assertEqual(plain.decide(0)["selected"],3)
        self.assertEqual(long.decide(0)["selected"],0)

    def test_costs_frozen_and_unknown_future_unavailable(self):
        costs = {3:2,0:5,1:4,2:1}
        a,b = planner(costs),planner(costs)
        costs[3] = 10000
        action = a.decide(0)
        self.assertEqual(action,b.decide(0))
        for p in (a,b):
            p.observe(0,(2,))
            p.complete(action["selected"],10)
        current = a.decide(10)
        self.assertEqual(current,b.decide(10))
        a.observe(10,(0,2))
        b.observe(10,(3,1))
        self.assertEqual(current["observations"],1)
        self.assertEqual(current["last_observation_ns"],0)
        for p in (a,b):
            p.complete(current["selected"],11)
        self.assertNotEqual(a.decide(11)["predictions"], b.decide(11)["predictions"])

    def test_unconfirmed_failure_and_out_of_order_callbacks(self):
        p = planner(dict.fromkeys(FILES,1))
        selected = p.decide(0)["selected"]
        other = next(f for f in FILES if f!=selected)
        for action in (lambda:p.decide(0),lambda:p.complete(other,1),lambda:p.fail(other,1),
                       lambda:p.complete(selected,0)):
            with self.assertRaises(ValueError):
                action()
        p.observe(2,(2,))
        for action in (lambda:p.observe(1,(0,)), lambda:p.fail(selected,2), lambda:p.complete(selected,2)):
            with self.assertRaises(ValueError):
                action()
        self.assertEqual(p.completed,[])
        p.fail(selected,3)
        self.assertEqual(p.completed,[])
        self.assertEqual(p.failed_file,selected)
        for action in (lambda:p.complete(selected,4), lambda:p.fail(selected,4),
                       lambda:p.observe(4,(1,)),lambda:p.decide(3)):
            with self.assertRaises(ValueError):
                action()
        q = planner(dict.fromkeys(FILES,1))
        selected = q.decide(0)["selected"]
        q.complete(selected,3)
        q.decide(3)
        with self.assertRaises(ValueError):
            q.complete(selected,3)
        with self.assertRaises(ValueError):
            q.fail(selected,4)
        self.assertEqual(q.completed,[selected])

    def test_invalid_estimates(self):
        for invalid in ({}, {0:1,1:1,2:0,3:1},{0:1,1:1,2:True,3:1},
                        {0:1,1:1,2:3.4,3:1},{0:1,1:1,2:1,3:2**63}):
            with self.assertRaises(ValueError):
                planner(invalid)


if __name__=="__main__":
    unittest.main()

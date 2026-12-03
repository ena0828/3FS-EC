import math
import unittest

from planner import Planner


class PlannerTest(unittest.TestCase):
    def test_truncation_allows_two_pages_in_one_file(self):
        p = Planner([3,2,1,0], {(-1,0):4, (0,-1):5, (0,0):7}, start_ns=100)
        first = p.decide(100)
        self.assertEqual(first["selected"],0)
        predictions = {tuple(r["path"]):r["probability"] for r in first["predictions"]}
        self.assertEqual(len(predictions),21)
        self.assertAlmostEqual(sum(predictions.values()),1)
        self.assertAlmostEqual(predictions[()],4.5/26.5)
        self.assertAlmostEqual(predictions[(0,)],5.5/26.5)
        self.assertAlmostEqual(predictions[(0,0)],7.5/26.5)

    def test_update_before_counting_observation(self):
        agent = Planner([0,1,2,3], {}, start_ns=20)
        decision = agent.decide(20)
        self.assertEqual(decision["order"],[0,1,2,3])
        for i in range(8):
            agent.observe(20+i,(3,3))
        agent.complete(0,30)
        decision = agent.decide(30)
        self.assertEqual(decision["selected"],3)
        expected=sum(math.log((16/21+i)/(16+i)*21) for i in range(8))
        self.assertAlmostEqual(decision["log_odds"],expected)
        self.assertAlmostEqual(decision["adaptive_probability"],1/(1+math.exp(-expected)))
        self.assertEqual(decision["observations"],8)
        self.assertEqual(decision["last_observation_ns"],27)

    def test_feedback_boundary_and_identity(self):
        agent = Planner([0,1,2,3], {}, start_ns=20)
        with self.assertRaises(ValueError):
            agent.observe(20,())
        self.assertEqual(agent.decide(20)["selected"],0)
        with self.assertRaises(ValueError):
            agent.decide(20)
        agent.observe(22,())
        for action in (lambda:agent.complete(1,25), lambda:agent.complete(0,22),
                       lambda:agent.observe(21,()), lambda:agent.complete(False,25)):
            with self.assertRaises(ValueError):
                action()
        agent.complete(0,25)
        self.assertEqual(agent.decide(25)["selected"],1)
        agent.observe(25,())

    def test_no_feedback_reproduces_open_loop(self):
        p=Planner([2,0,3,1], {(2,1):11,(1,):4,(0,3):2,(3,0):7}, start_ns=0)
        first=p.decide(0)
        actions=[]
        decision=first
        for tick in range(1,5):
            file=decision["selected"]
            actions.append(file)
            p.complete(file,tick)
            if tick!=4:
                decision=p.decide(tick)
        self.assertEqual(actions,first["order"])
        with self.assertRaises(ValueError):
            p.decide(4)

    def test_invalid_inputs(self):
        for ref,counts,start in [([0,0,1,2],{},0),([0,1,2,True],{},0),
                                  ([0,1,2,3],{(1,):-2},0),([0,1,2,3],{},-1)]:
            with self.assertRaises(ValueError):
                Planner(ref,counts,start_ns=start)


if __name__=="__main__":
    unittest.main()

import unittest

from cost_planner import CostPlanner, prefix_value
from planner import Planner


class CostPlannerTest(unittest.TestCase):
    def test_last_token_and_layer_increments(self):
        self.assertEqual([prefix_value(d,n)[0] for d,n in [(0,0),(1,128),(1,129),(2,256),(2,257),(2,1000)]],
                         [0,127,128,255,256,256])
        history = {((0,0),256):2, ((2,-1),300):1}
        planner = CostPlanner(range(4),history,start_ns=0)
        unit = 20*128*129
        self.assertEqual(planner.marginal_weights[(0,0)][1],
                         (20*256*257+2*20*255*256-3*unit)/(3*unit))
        self.assertEqual(planner.marginal_weights[(1,1)][1],(20*256*257-unit)/unit)
        self.assertEqual(planner.marginal_weights[(2,)],(1.0,))
        with self.assertRaises(ValueError):
            CostPlanner(range(4),{((0,1),255):1},start_ns=0)

    def test_weight_can_change_action_with_identical_posterior(self):
        history = {((0,),200):20, ((1,1),300):9}
        pages = Planner(range(4),{(0,):20,(1,1):9},start_ns=0)
        costs = CostPlanner(range(4),history,start_ns=0)
        page_action, cost_action = pages.decide(0), costs.decide(0)
        self.assertEqual(page_action["predictions"],cost_action["predictions"])
        self.assertEqual((page_action["selected"],cost_action["selected"]),(0,1))
        for planner in (pages,costs):
            planner.observe(1,(2,2))
            with self.assertRaises(ValueError):
                planner.complete(planner.inflight,1)
            planner.complete(planner.inflight,2)
        self.assertEqual(pages.decide(2)["predictions"], costs.decide(2)["predictions"])


if __name__=="__main__":
    unittest.main()

import unittest

from cost_planner import CostPlanner
from stable_planner import StablePlanner


class StablePlannerTest(unittest.TestCase):
    def second_decision(self, hot_requests):
        planner = StablePlanner(range(4), {(0, 1): 40}, start_ns=0)
        self.assertEqual(planner.decide(0)["selected"], 0)
        for timestamp in range(1, hot_requests + 1):
            planner.observe(timestamp, (3,))
        planner.complete(0, 100)
        return planner, planner.decide(100)

    def test_no_observations_keep_window_start_order(self):
        planner, decision = self.second_decision(0)
        self.assertEqual(decision["deletion_votes"], {})
        self.assertEqual((decision["initial_next"], decision["proposed"], planner.inflight), (1, 1, 1))

    def test_one_observation_decides_switch(self):
        planner, decision = self.second_decision(13)
        self.assertEqual((decision["proposed"], decision["selected"]), (3, 1))
        self.assertEqual(decision["deletion_votes"], {1: 13})
        self.assertEqual(decision["order"][0], planner.inflight)
        self.assertEqual(planner.since_fault, {(3,): 13})
        with self.assertRaises(ValueError):
            planner.complete(3, 101)
        self.assertEqual(planner.completed, [0])
        self.assertEqual(planner.inflight, 1)

    def test_switch_survives_every_deletion(self):
        planner, decision = self.second_decision(14)
        self.assertEqual((decision["initial_next"], decision["proposed"], decision["selected"]), (1, 3, 3))
        self.assertEqual(decision["deletion_votes"], {3: 14})
        self.assertEqual(planner.since_fault, {(3,): 14})
        with self.assertRaises(ValueError):
            planner.decide(100)
        planner.complete(3, 101)
        with self.assertRaises(ValueError):
            planner.complete(3, 102)
        self.assertEqual(planner.completed, [0, 3])

    def test_input_scope(self):
        with self.assertRaises(ValueError):
            StablePlanner(range(3), {}, start_ns=0)
        with self.assertRaises(ValueError):
            StablePlanner([0, 1, 2, 2], {}, start_ns=0)

        class CostStability(StablePlanner, CostPlanner):
            pass

        with self.assertRaisesRegex(TypeError, "equal-page"):
            CostStability(range(4), {}, start_ns=0)


if __name__ == "__main__":
    unittest.main()

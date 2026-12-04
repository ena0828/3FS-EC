from itertools import permutations
import unittest

from planner import Planner
from risk_planner import RiskPlanner, scenario_masks


class RiskPlannerTest(unittest.TestCase):
    def test_shared_outage_and_full_read_controls(self):
        aligned = scenario_masks("SSSS", (0,))
        self.assertEqual(aligned, (0,) + (15,) * 8 + (0,))
        self.assertEqual(scenario_masks("FFFF", (0, 1, 3)), (0,) * 30)
        rotating = scenario_masks("SSSS", (1,))
        self.assertEqual([sum(bool(m & (1 << i)) for m in rotating) for i in range(4)], [8]*4)
        self.assertEqual(sum((m & 3) == 3 for m in rotating), 7)

    def test_scoring_differs_from_heat_only(self):
        history = {(0,): 100, (1,): 80}
        blind = Planner(range(4), history, start_ns=0)
        aware = RiskPlanner(range(4), history, start_ns=0, scenarios=scenario_masks("SFSF", (0,)))
        self.assertEqual(blind.decide(0)["selected"], 0)
        self.assertEqual(aware.decide(0)["selected"], 1)
        with self.assertRaises(ValueError):
            aware.complete(0, 1)
        self.assertEqual(aware.completed, [])

    def test_all_dispatches_match_blind_for_unreadable_sources(self):
        history = {(10, 3): 10, (3, 3): 4, (): 3}
        args = (tuple([10, 3, 8, 2]), history)
        blind = Planner(*args, start_ns=0)
        aware = RiskPlanner(*args, start_ns=0, scenarios=(0,) * 10)
        for tick in range(4):
            a, b = aware.decide(tick), blind.decide(tick)
            self.assertEqual(a, b)
            for planner in (aware, blind):
                planner.observe(tick, (8, 8))
                planner.complete(a["selected"], tick + 1)

    def test_shared_scenarios_score_every_suffix(self):
        files = [11, 2, 6, 8]
        bits = {f: 1 << i for i, f in enumerate(sorted(files))}
        masks = scenario_masks("FSFS", (0, 1, 3))
        planner = RiskPlanner(files, {(8, 6): 12, (2, 8): 3, (8, 8): 7}, start_ns=0, scenarios=masks)
        for tick in range(4):
            report = planner.decide(tick)
            remaining = [f for f in files if f not in planner.completed]
            self.assertEqual(len(report["candidates"]),len(list(permutations(remaining))))
            for candidate in report["candidates"]:
                total = 0.0
                for before in masks:
                    available = before | sum(bits[f] for f in planner.completed)
                    for file in candidate["order"][:-1]:
                        available |= bits[file]
                        for sample in report["predictions"]:
                            for page in sample["path"]:
                                if not (available & bits[page]):
                                    break
                                total += sample["probability"] / len(masks)
                self.assertAlmostEqual(candidate["score"], total, places=11)
            planner.observe(tick, (6, 11))
            planner.complete(report["selected"], tick + 1)

    def test_unconditional_read_and_invalid_masks(self):
        planner = RiskPlanner(range(4), {(3, 3): 9}, start_ns=0, scenarios=(15,))
        scores = [row["score"] for row in planner.decide(0)["candidates"]]
        self.assertEqual(len(set(scores)), 1)
        for invalid in ((), (16,), (-1,), (True,)):
            with self.assertRaises(ValueError):
                RiskPlanner(range(4), {}, start_ns=0, scenarios=invalid)


if __name__ == "__main__":
    unittest.main()

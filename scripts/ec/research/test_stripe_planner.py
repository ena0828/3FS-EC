import gzip
import json
import os
from pathlib import Path
import unittest

from stripe_planner import StripePlanner


def config(n=4, *, chain=False):
    paths = [list(range(i + 1)) if chain else [i] for i in range(n)]
    return dict(reference=list(reversed(range(n))), paths=[[]] + paths, prior=[],
                start_ns=0, scenarios=[0], repair_ns={str(i): 1 for i in range(n)})


class StripePlannerTests(unittest.TestCase):
    def test_empty_prior_and_no_arrivals_preserve_ties(self):
        cfg = config()
        planner = StripePlanner(cfg)
        for start, stripe in enumerate(cfg["reference"]):
            action = planner.decide(start)
            self.assertEqual(action["selected"], stripe)
            self.assertEqual(action["observations"], 0)
            self.assertIsNone(action["last_observation_ns"])
            self.assertEqual(action["historical_requests"], 0)
            self.assertEqual(action["prediction_den"], 80)
            planner.complete(stripe, start + 1)
        self.assertEqual(planner.completed, cfg["reference"])
        with self.assertRaises(ValueError):
            planner.decide(planner.boundary)

    def test_demand_changes_only_the_next_dispatch(self):
        planner = StripePlanner(config())
        self.assertEqual(planner.decide(0)["selected"], 3)
        planner.observe(0, [0])
        planner.observe(0, [])
        planner.observe(1, [0])
        with self.assertRaises(ValueError):
            planner.decide(1)
        self.assertEqual(planner.inflight, 3)
        planner.complete(3, 2)
        action = planner.decide(2)
        self.assertEqual(action["selected"], 0)
        self.assertEqual(action["observations"], 3)
        self.assertEqual(action["prediction_den"], 95)
        self.assertEqual(dict(action["terms"]), {1: 26, 2: 16, 4: 16, 8: 16})
        planner.observe(2, [1])  # Equality with the previous end belongs here.

    def test_invalid_feedback_leaves_the_interval_open(self):
        planner = StripePlanner(config())
        with self.assertRaises(ValueError):
            planner.observe(0, [])
        stripe = planner.decide(0)["selected"]
        planner.observe(4, [])
        for ns, path in ((3, []), (5, [4]), (5, [False]), (5, [0, 1]), (True, [])):
            with self.subTest(ns=ns, path=path), self.assertRaises(ValueError):
                planner.observe(ns, path)
        for submit in (planner.complete, planner.fail):
            for file, time in ((stripe - 1, 5), (True, 5), (stripe, 0), (stripe, 4), (stripe, 1 << 63)):
                with self.subTest(file=file, time=time), self.assertRaises(ValueError):
                    submit(file, time)
        self.assertEqual((planner.inflight, planner.observations, planner.boundary), (stripe, 1, 0))
        planner.fail(stripe, 5)
        self.assertEqual(planner.failed_file, stripe)
        self.assertEqual(planner.completed, [])
        for submit in (lambda: planner.decide(5), lambda: planner.complete(stripe, 6),
                       lambda: planner.fail(stripe, 6), lambda: planner.observe(5, [])):
            with self.assertRaises(ValueError):
                submit()

    def test_deep_path_and_solver_transition(self):
        cfg = config(16, chain=True)
        cfg["prior"] = [[list(range(8)), 2]]
        planner = StripePlanner(cfg)
        for start in range(16):
            action = planner.decide(start)
            self.assertEqual(action["method"], "local" if start < 8 else "subset")
            self.assertLessEqual(action["lower"], action["upper"])
            self.assertEqual(len(action["order"]), 16 - start)
            self.assertEqual(action["observations"], start)
            planner.observe(start, list(range(8)))
            planner.complete(action["selected"], start + 1)
        self.assertEqual(sorted(planner.completed), list(range(16)))

    def test_reject_ambiguous_registration(self):
        cfg = config()
        for overrides in (dict(reference=[0, 0, 2, 3]), dict(reference=[0, 1, 2]),
                          dict(paths=[[], [0], [1], [2], [1, 2, 3]]),
                          dict(paths=[[], [0], [1, 0], [2], [3]]),
                          dict(paths=[[], [0], [1], [2], [True]]),
                          dict(prior=[[[0], 0], [[0], 1]]), dict(prior=[[[0, 1], 1]]),
                          dict(prior=[[[], -1]]), dict(scenarios=[]), dict(scenarios=[16]),
                          dict(repair_ns={"1": 1}), dict(start_ns=-1)):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                StripePlanner(cfg | overrides)

    @unittest.skipUnless(os.environ.get("R111_POLICY_DIR"), "requires the R111 projection and action ledgers")
    def test_r111_registered_actions(self):
        """Reproduce the first toolagent window of each registered size and depth."""
        root = Path(os.environ["R111_POLICY_DIR"])
        cases = {(depth, n) for depth in (2, 8) for n in (4, 8, 16)}
        name = "toolagent.jsonl.gz"
        with gzip.open(root / "windows-01" / name, "rt") as windows, gzip.open(root / "run-01" / name, "rt") as runs:
            for raw, output in zip(windows, runs, strict=True):
                w, run = json.loads(raw), json.loads(output)
                case = w["depth"], w["n"]
                if case not in cases:
                    continue
                self.assertEqual((run["depth"], run["n"], run["ordinal"]), (*case, w["ordinal"]))
                paths = [[]]
                for i in range(w["n"]):
                    chain = [i]
                    while w["files"][chain[-1]][1] >= 0:
                        chain.append(w["files"][chain[-1]][1])
                    paths.append(chain[::-1])
                planner = StripePlanner(dict(reference=w["fifo"], paths=paths, prior=w["prior"],
                                             start_ns=w["start"], scenarios=run["masks"],
                                             repair_ns={str(i): t for i, t in enumerate(run["estimates"])}))
                pos = 0
                for reference in run["arms"]["feedback"]["actions"]:
                    action = planner.decide(planner.boundary)
                    for key in ("order", "lower", "upper", "exact", "method", "states", "prediction_den"):
                        self.assertEqual(action[key], reference[key])
                    self.assertEqual(action["terms"], [tuple(t) for t in reference["terms"]])
                    for key, archived in (("selected", "file"), ("now_ns", "start"), ("observations", "seen"),
                                          ("last_observation_ns", "last"), ("confirmed", "before")):
                        self.assertEqual(action[key], reference[archived])
                    end = planner.boundary + run["actual"][action["selected"]]
                    self.assertEqual(end, reference["end"])
                    while pos < len(w["arrivals"]) and w["arrivals"][pos][0] < end:
                        tick, _, path, _ = w["arrivals"][pos]
                        planner.observe(tick, path)
                        pos += 1
                    planner.complete(action["selected"], end)
                self.assertEqual(sorted(planner.completed), list(range(w["n"])))
                cases.remove(case)
                if not cases:
                    break
        self.assertFalse(cases, cases)


if __name__ == "__main__":
    unittest.main()

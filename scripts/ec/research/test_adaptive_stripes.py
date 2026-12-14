from collections import Counter
from itertools import permutations
import random
import unittest

from adaptive_stripes import AdaptiveStripePlanner, WeightedStripePlanner
from exact_prefix import solve_exact
from prefix_queue import RepairQueue, requirements


def config(size=4, chain=False):
    paths = [list(range(i + 1)) if chain else [i] for i in range(size)]
    return dict(reference=list(range(size)), repair_ns={str(i): 12 for i in range(size)},
                paths=[[]] + paths, scenarios=[0], prior=[], start_ns=0,
                marginal_work={str(i): 1 for i in range(size)},
                service_class={str(i): i % 2 for i in range(size)})


def loss(order, costs, terms, confirmed=0):
    times = [0] * len(costs)
    t = 0
    for i in order:
        t += costs[i]
        times[i] = t
    return sum(w * max((t for i, t in enumerate(times) if m & ~confirmed & (1 << i)), default=0)
               for m, w in terms.items())


class ExactPrefixTests(unittest.TestCase):
    def test_forest_merges_high_density_descendants_and_keeps_fifo_ties(self):
        # Jobs 1 and 2 compete to follow 0. A merged group's tie is broken
        # by its first job, not by the highest-weight member or the job ID.
        for fifo in ([2, 3, 0, 1], [1, 0, 3, 2], [3, 2, 1, 0]):
            costs = [1, 1, 1, 3]
            terms = {1: 1, 3: 7, 5: 7, 8: 15}
            plan = solve_exact(RepairQueue(costs, fifo), terms)
            expected = min(permutations(fifo), key=lambda p: loss(p, costs, terms))
            self.assertEqual(plan["order"], list(expected))
            self.assertEqual(plan["method"], "prefix-forest")
            self.assertEqual(plan["lower"], loss(expected, costs, terms))
            self.assertEqual(plan["lower"], plan["upper"])

    def test_forest_after_receipt_merges_paths_and_leaves_unused_jobs_last(self):
        queue = RepairQueue([1, 2, 3, 1, 9, 3], [5, 4, 3, 1, 2, 0])
        terms = {1: 9, 3: 7, 2: 3, 7: 11, 11: 5, 8: 0}
        plan = solve_exact(queue, terms, confirmed=1)
        candidates = permutations([i for i in queue.fifo if i])
        expected = min(candidates, key=lambda p: loss(p, queue.cost, terms, 1))
        self.assertEqual(plan["method"], "prefix-forest")
        self.assertEqual(plan["order"], list(expected))
        self.assertEqual(plan["order"][-2:], [5, 4])
        self.assertEqual(plan["upper"], loss(expected, queue.cost, terms, 1))

    def test_non_tree_or_missing_positive_parent_uses_general_solver(self):
        queue = RepairQueue([1, 2, 3, 4], [2, 3, 0, 1])
        for terms in ({1: 7, 2: 4, 3: 9}, {1: 7, 3: 0, 7: 2}, {1: 2, 2: 3, 7: 4}):
            plan = solve_exact(queue, terms)
            expected = min(permutations(queue.fifo), key=lambda p: loss(p, queue.cost, terms))
            self.assertEqual(plan["method"], "closure-subset")
            self.assertEqual(plan["order"], list(expected))
            self.assertEqual(plan["upper"], loss(expected, queue.cost, terms))

    def test_local_counterexample(self):
        queue = RepairQueue([4] + [1] * 15, [2, 0, 1, *range(3, 16)])
        terms = {1: 10, 3: 10, 4: 3}
        self.assertEqual(queue.solve(terms)["upper"], 113)
        plan = solve_exact(queue, terms)
        self.assertEqual(plan["order"][:3], [0, 1, 2])
        self.assertEqual(plan["upper"], 108)
        self.assertEqual(plan["lower"], 108)
        self.assertLess(plan["states"], 1 << 16)

    def test_crossing_requirements_against_permutations(self):
        rng = random.Random(0xECCA)
        for n in range(2, 8):
            for k in range(10):
                costs = [rng.randrange(1, 9) for _ in range(n)]
                fifo = rng.sample(range(n), n)
                terms = {rng.randrange(1 << n): rng.randrange(10) << 90 for _ in range(8)}
                done = 0 if k % 2 else rng.randrange((1 << n) - 1)
                pending = [i for i in fifo if not done & (1 << i)]
                opt = min(loss(p, costs, terms, done) for p in permutations(pending))
                queue = RepairQueue(costs, fifo)
                plan = solve_exact(queue, terms, confirmed=done)
                self.assertCountEqual(plan["order"], pending)
                self.assertEqual(loss(plan["order"], costs, terms, done), opt)
                self.assertEqual(plan["lower"], plan["upper"])
                self.assertEqual(plan["upper"], opt)
                self.assertEqual(solve_exact(queue, dict(reversed(terms.items())), confirmed=done), plan)

    def test_dense_equal_priorities_and_invalid_masks(self):
        fifo = list(reversed(range(10)))
        queue = RepairQueue([1] * 10, fifo)
        for weights in ({i: 1 for i in range(1024)}, {1023: 1}, {}, {1 << i: 7 for i in fifo}):
            plan = solve_exact(queue, weights)
            self.assertEqual(plan["order"], fifo)
            self.assertEqual(plan["upper"], loss(fifo, queue.cost, weights))
        for weights in ({False: 1}, {1024: 1}, {2: -1}):
            with self.assertRaises(ValueError):
                solve_exact(queue, weights)
        with self.assertRaises(ValueError):
            solve_exact(RepairQueue([1] * 17, range(17)), {})
        with self.assertRaises(ValueError):
            solve_exact(queue, {}, confirmed=1023)

    def test_each_marginal_is_charged_once(self):
        paths = {(0, 1, 2): 2, (0, 1): 3}
        # The second scenario can initially read 0 and 2 but still needs 1.
        terms = requirements(paths, [0, 5], 3, marginal=[3, 10, 7])
        self.assertEqual(terms, {1: 15, 3: 50, 7: 14, 0: 15, 2: 64})
        for bad in ([0, -1, 0], [2, 1], [True, 1, 2]):
            with self.assertRaises(ValueError):
                requirements(paths, [0], 3, marginal=bad)


class AdaptiveStripeTests(unittest.TestCase):
    def test_historical_weights_empty_paths_and_latest_requests(self):
        cfg = config()
        cfg["prior"] = [([0], 1000)]
        planner = AdaptiveStripePlanner(cfg)
        self.assertEqual(planner.decide(0)["selected"], 0)
        for i in range(40):
            planner.observe(i, [2] if i < 24 else [3])
            self.assertEqual(sum(planner.mass), 3 << 20)
            self.assertGreaterEqual(min(planner.mass), 1 << 15)
            demand, normalizer = planner._forecast()
            self.assertEqual(sum(demand.values()), normalizer)
        self.assertEqual(+planner.counts, Counter({(3,): 16}))
        planner.complete(0, 41)
        after = planner.decide(41)
        self.assertEqual(after["selected"], 3)
        self.assertEqual(after["observations"], 40)
        self.assertEqual(after["last_observation_ns"], 39)
        self.assertEqual(after["predicted_ns"], [22, 12, 22, 12])
        self.assertGreater(after["forecast_mass"][2], after["forecast_mass"][0])
        planner.observe(41, [])
        demand, normalizer = planner._forecast()
        self.assertGreater(demand[()], 0)
        self.assertEqual(sum(demand.values()), normalizer)

    def test_receipt_rejection_and_delay_clamping(self):
        planner = AdaptiveStripePlanner(config())
        self.assertEqual(planner.decide(0)["selected"], 0)
        snapshot = planner._forecast()
        with self.assertRaises(ValueError):
            planner.observe(0, [0, 3])
        self.assertEqual(snapshot, planner._forecast())
        with self.assertRaises(ValueError):
            planner.complete(2, 99)
        self.assertFalse(planner.delays)
        planner.complete(0, 12000)
        next_plan = planner.decide(12000)
        self.assertEqual(next_plan["predicted_ns"], [24, 12, 24, 12])
        self.assertEqual(next_plan["selected"], 1)
        planner.complete(1, 12001)
        self.assertEqual(planner.decide(12001)["predicted_ns"], [24, 9, 24, 9])

    def test_retiring_even_a_readable_ancestor_clips_the_whole_path(self):
        cfg = config(chain=True)
        cfg["scenarios"] = [0, 1]
        planner = AdaptiveStripePlanner(cfg)
        self.assertEqual(planner.decide(0)["selected"], 0)
        planner.observe(0, [0, 1, 2])
        planner.supersede(0, 100)
        after = planner.decide(100)
        self.assertEqual(after["terms"], [])
        self.assertEqual(after["order"], [1, 2, 3])
        self.assertEqual(after["predicted_ns"], [12] * 4)
        planner.fail(1, 101)
        with self.assertRaises(ValueError):
            planner.decide(101)
        self.assertFalse(planner.delays)

    def test_weighted_uses_cumulative_demand_and_fixed_service_times(self):
        cfg = config()
        del cfg["service_class"]
        cfg["prior"] = [([0], 20), ([3], 4)]
        cfg["marginal_work"]["3"] = 10
        planner = WeightedStripePlanner(cfg)
        first = planner.decide(0)
        self.assertEqual(first["selected"], 3)
        self.assertEqual(first["lower"], first["upper"])
        for ns in range(30):
            planner.observe(ns, [2])
        planner.complete(3, 900)
        policy = planner.decide(900)
        self.assertEqual(policy["selected"], 2)
        self.assertEqual(policy["predicted_ns"], [12] * 4)
        self.assertEqual(policy["prediction_den"], (16 + 30) * (2 * 24 + 5))
        self.assertNotIn("forecast_mass", policy)
        self.assertEqual(policy["upper"], min(
            loss(p, policy["predicted_ns"], dict(policy["terms"]), 1 << 3)
            for p in permutations([0, 1, 2])))

    def test_marginal_cost_breaks_popularity_order(self):
        cfg = config()
        cfg["prior"] = [([0], 20), ([3], 4)]
        self.assertEqual(AdaptiveStripePlanner(cfg).decide(0)["selected"], 0)
        cfg["marginal_work"]["3"] = 10
        self.assertEqual(AdaptiveStripePlanner(cfg).decide(0)["selected"], 3)
        for col in ("service_class", "marginal_work"):
            for v in (None, {"1": 2}, dict(cfg[col], x=1), {**cfg[col], "2": True},
                      {**cfg[col], "0": -1}, {**cfg[col], "0": 1 << 63}):
                with self.assertRaises(ValueError):
                    AdaptiveStripePlanner({**cfg, col: v})


if __name__ == "__main__":
    unittest.main()

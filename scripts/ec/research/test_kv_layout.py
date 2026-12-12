import random
import unittest

from kv_layout import plan_files


def independent_cost(pages, ends, limit):
    start = total = payload = 0
    for end in ends:
        group = pages[start:end]
        size = sum(p["bytes"] for p in group)
        if len(group) > limit or size > 10 << 20:
            return None
        if len(group) > 1 and (not group[0]["cohort"] or len({p["cohort"] for p in group}) != 1):
            return None
        copies = 12 * (1 + sum(p["rewrites"] for p in group))
        q, r = divmod(size, 10)
        width = q + bool(r)
        allocated = next(1 << s for s in range(16, 21) if 1 << s >= width)
        total += copies * allocated
        payload += copies * width
        start = end
    return total, len(ends), payload


class KvLayoutTests(unittest.TestCase):
    def test_equal_slots_have_different_update_costs(self):
        pages = [dict(bytes=160 << 10, cohort="A", rewrites=0) for _ in range(8)]
        fixed = plan_files(pages, 8)
        self.assertEqual(fixed["files"], 1)
        self.assertEqual(fixed["initial_slot_bytes"], 12 * (128 << 10))
        for i in (2, 5):
            pages[i]["rewrites"] = 1
        result = plan_files(pages, 8)
        self.assertEqual([g["stop"] for g in result["groups"]], [4, 8])
        self.assertEqual(result["initial_slot_bytes"], fixed["initial_slot_bytes"])
        self.assertEqual(result["retained_slot_bytes"], 3 << 20)
        self.assertEqual(result["retained_fragment_bytes"], 3 << 20)

    def test_changes_never_cross_cohort_boundaries(self):
        pages = [dict(bytes=257, cohort=k, rewrites=0) for k in ("x", "x", None, None, "y", "x")]
        result = plan_files(pages, 6)
        self.assertEqual([g["stop"] for g in result["groups"]], [2, 3, 4, 5, 6])
        self.assertEqual(result["groups"][0]["shard_bytes"], 52)
        self.assertEqual(plan_files(pages, 1)["files"], 6)

    def test_all_cuts_of_heterogeneous_batches(self):
        randomizer = random.Random(127)
        for n in range(1, 10):
            for sample in range(20):
                limit = randomizer.randint(1, n)
                pages = [dict(bytes=randomizer.choice([1, 257, 163840, 655361, 1048576, 4 << 20, 10 << 20]),
                              cohort=randomizer.choice(["A", "B", None]) if sample % 2 else "cohort",
                              rewrites=randomizer.randint(0, 8)) for _ in range(n)]
                candidates = []
                for mask in range(1 << (n - 1)):
                    ends = [i + 1 for i in range(n - 1) if mask & (1 << i)] + [n]
                    outcome = independent_cost(pages, ends, limit)
                    if outcome:
                        candidates.append(outcome)
                plan = plan_files(pages, limit)
                ends = [g["stop"] for g in plan["groups"]]
                self.assertEqual([g["first"] for g in plan["groups"]], [0] + ends[:-1])
                self.assertEqual(ends[-1], n)
                self.assertEqual(independent_cost(pages, ends, limit), min(candidates))
                self.assertEqual((plan["retained_slot_bytes"], plan["files"], plan["retained_fragment_bytes"]),
                                 min(candidates))

    def test_registration_limits(self):
        page = dict(bytes=1, rewrites=0, cohort=None)
        for k, bad in (("bytes", 0), ("bytes", (10 << 20) + 1), ("rewrites", True),
                       ("cohort", ""), ("bytes", 1.1), ("rewrites", -1), ("other", 1)):
            with self.assertRaises(ValueError):
                plan_files([{**page, k: bad}], 1)
        for bad in (0, True, 65, "3"):
            with self.assertRaises(ValueError):
                plan_files([page], bad)
        for bad in ([], [page] * 4097, [{}]):
            with self.assertRaises(ValueError):
                plan_files(bad, 2)


if __name__ == "__main__":
    unittest.main()

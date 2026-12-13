import copy
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from helper_order import direct_order, plan_direct


def reference(sources, targets, client, prices):
    """Enumerate domain strings directly, including each possible omitted source."""
    best = None
    for omit in ([None] if len(sources) == 10 else sorted(sources)):
        def visit(path, remaining):
            nonlocal best
            if remaining:
                tried = set()
                for shard in remaining:
                    if sources[shard] not in tried:
                        tried.add(sources[shard])
                        visit(path + (shard,), [j for j in remaining if j != shard])
                return
            domains = [client] + [sources[i] for i in path]
            edges = [len(targets) * prices[a][b] for a, b in zip(domains, domains[1:])]
            edges.append(sum(prices[domains[-1]][d] for d in targets.values()))
            value = sum(edges), max(edges), path
            if best is None or value < best:
                best = value

        visit((), [i for i in sorted(sources) if i != omit])
    return list(best[2]), best[0], best[1]


class DirectOrderTest(unittest.TestCase):
    def setUp(self):
        endpoints = [dict(shard=i, node_decimal=str(10001 + i)) for i in range(12)]
        self.snapshot = dict(schema=1, kind="ec_tree_read_allocations", scope="captured_read_snapshot",
                             cluster="trial", journal=dict(snapshot_state="active"), shard_bytes=524288,
                             network_io_performed=False, metadata_observation_only=True, gc_authorized=False,
                             slots=[dict(stripe_decimal="23", revision_decimal="5", kind="data")],
                             revisions=[dict(stripe_decimal="23", revision_decimal="5", endpoints=endpoints)])
        self.topology = dict(cluster="trial", nodes={str(i + 10001): i % 2 for i in range(14)},
                             replacements={"0": "10013", "11": "10014"}, client=0, prices=[[0, 1], [1, 0]])

    def test_client_seed_and_two_terminal_sends(self):
        original = copy.deepcopy((self.snapshot, self.topology))
        proposal = plan_direct(self.snapshot, self.topology, "23")
        self.assertEqual((self.snapshot, self.topology), original)
        self.assertEqual(proposal, dict(stripe_decimal="23", revision_decimal="5", replacement_mask_decimal="2049",
                                        source_order=[2, 4, 6, 8, 10, 1, 3, 5, 7, 9], weighted_bytes=3 * 524288,
                                        peak_stage_weighted_bytes=2 * 524288))

    def test_single_loss_may_omit_the_first_healthy_shard(self):
        sources = {i: int(i != 0) for i in range(11)}
        self.assertEqual(direct_order(sources, {11: 1}, 1, [[0, 2], [4, 0]]), (list(range(1, 11)), 0, 0))

    def test_large_equal_prices_choose_canonical_order(self):
        sources = {i: i for i in reversed(range(11))}
        weight = 2**64 - 1
        self.assertEqual(direct_order(sources, {11: 11}, 12, [[weight] * 13 for _ in range(13)]),
                         (list(range(10)), 11 * weight, weight))

    def test_asymmetric_cost_ties_and_single_or_double_loss(self):
        rng = random.Random(127474)
        for losses in (1, 2):
            for n in (2, 3):
                for _ in range(4):
                    costs = [[rng.randrange(4) for _ in range(n)] for _ in range(n)]
                    positions = rng.sample(range(12), 12)
                    sources = {i: rng.randrange(n) for i in positions[losses:]}
                    targets = {i: rng.randrange(n) for i in positions[:losses]}
                    args = sources, targets, rng.randrange(n), costs
                    self.assertEqual(direct_order(*args), reference(*args))

    def test_reject_invalid_partition_domain_and_weights(self):
        sources = {i: 0 for i in range(10)}
        for src, dest, c, prices in [
                (sources, {10: 0}, 0, [[1]]), (sources, {11: 0, 9: 0}, 0, [[1]]),
                (sources, {10: 0, 11: -1}, 0, [[1]]), (sources, {10: 0, 11: 0}, True, [[1]]),
                (sources, {10: 0, 11: 0}, 0, [[False]]), (sources, {10: 0, 11: 0}, 0, [[-1]]),
                (sources, {10: 0, 11: 0}, 0, [[1, 2]]), (sources, {10: 0, 11: 0}, 0, [[1 << 64]])]:
            with self.assertRaises(ValueError):
                direct_order(src, dest, c, prices)

    def test_bad_exports_and_unmapped_locations_are_not_usable(self):
        for change in (dict(journal=dict(snapshot_state="released")), dict(shard_bytes=0),
                       dict(cluster="other"), dict(slots=[]), dict(gc_authorized=True),
                       dict(network_io_performed=True), dict(revisions=self.snapshot["revisions"] * 2)):
            with self.assertRaises(ValueError):
                plan_direct({**self.snapshot, **change}, self.topology, "23")
        for change in (dict(client=5), dict(replacements={"00": "10013"}), dict(replacements={"1": "0"}),
                       dict(nodes={}), dict(cluster="other"), dict(prices=[[1]])):
            with self.assertRaises(ValueError):
                plan_direct(self.snapshot, {**self.topology, **change}, "23")
        self.snapshot["revisions"][0]["endpoints"][0]["shard"] = False
        with self.assertRaises(ValueError):
            plan_direct(self.snapshot, self.topology, "23")

    def test_command_checks_duplicate_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            export, mapping = Path(tmp) / "snapshot", Path(tmp) / "mapping"
            export.write_text(json.dumps(self.snapshot))
            body = json.dumps(self.topology)
            mapping.write_text(body)
            cmd = [sys.executable, "-IB", str(Path(__file__).with_name("helper_order.py")), "--snapshot", str(export),
                   "--placement", str(mapping), "--stripe", "23"]
            self.assertEqual(json.loads(subprocess.check_output(cmd)), plan_direct(self.snapshot, self.topology, "23"))
            mapping.write_text(body[:-1] + ', "client": 0}')
            failed = subprocess.run(cmd, capture_output=True, check=False)
            self.assertEqual(failed.returncode, 2)
            self.assertEqual(failed.stdout, b"")
            self.assertIn(b"duplicate JSON field", failed.stderr)


if __name__ == "__main__":
    unittest.main()

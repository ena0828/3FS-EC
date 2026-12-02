import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import repair_paths as paths


def fixture(name):
    source = Path(paths.inventory.__file__).with_name("inventory." + name + ".json")
    return paths.inventory.load(source)


class RepairPathTests(unittest.TestCase):
    def test_two_erasures_and_copy_closed_forms(self):
        size = 131072
        inv = fixture("physical")
        for mode, selected in [("central", 12), ("pipeline", 12), ("helper-return", 42), ("helper-direct", 22)]:
            result = paths.describe(inv, mode, [0, 11], size)
            self.assertEqual(result["source_order"], list(range(1, 11)))
            self.assertEqual((result["mask"], result["replacement_slots_by_logical_shard"][0],
                              result["replacement_slots_by_logical_shard"][11]), (2049, 12, 13))
            totals = result["totals"]
            self.assertEqual(totals["healthy_copy"]["endpoint_payload_bytes"], 20 * size)
            self.assertEqual(totals["selected_repair"]["endpoint_payload_bytes"], selected * size)
            self.assertEqual(totals["all"]["cross_domain_payload_bytes"], (selected + 20) * size)
            for direction in ("interhost_sent_bytes", "interhost_received_bytes"):
                self.assertEqual(sum(host[direction] for host in result["hosts"].values()),
                                 totals["all"]["cross_host_payload_bytes"])

    def test_compact_chain_alternation_and_same_host_spare(self):
        size = 65537
        inv = fixture("compact")
        result = paths.describe(inv, "helper-direct", [0, 11], size)
        self.assertEqual(result["integrity_blocks_per_fragment"], 2)
        self.assertEqual(result["last_block_valid_bytes"], 1)
        self.assertEqual(result["totals"]["all"]["cross_host_payload_bytes"], 41 * size)
        appends = [e for e in result["edges"] if e["purpose"] == "replacement_append"]
        self.assertEqual([(e["from"]["slot"], e["to"]["slot"], e["cross_host"]) for e in appends],
                         [(10, 12, False), (10, 13, True)])
        alternate = [2, 4, 6, 8, 10, 1, 3, 5, 7, 9]
        for strategy, units in [("helper-direct", 25), ("helper-return", 30)]:
            summary = paths.describe(inv, strategy, [0, 11], size, alternate)
            self.assertFalse(summary["order_is_packaged_case_default"])
            self.assertEqual(summary["totals"]["all"]["cross_host_payload_bytes"], units * size)

    def test_nested_rpc_unwind_and_status_only(self):
        order = [5, 10, 9, 8, 7, 6, 4, 3, 2, 1]
        for mode, purpose, amount in [("helper-return", "completed_accumulators_response", 2),
                                      ("helper-direct", "status_only_response", 0)]:
            edges = paths.describe(fixture("compact"), mode, [0, 11], 1, order)["edges"]
            resp = [e for e in edges if e["purpose"] == purpose]
            self.assertEqual([e["from"]["slot"] for e in resp], list(reversed(order)))
            self.assertEqual([e["to"].get("slot") for e in resp], list(reversed(order[:-1]))+[None])
            self.assertEqual(sum(e["payload_bytes"] for e in resp), 10 * amount)

    def test_distinct_hosts_same_declared_domain(self):
        inv = copy.deepcopy(fixture("compact"))
        for host in inv["hosts"]:
            host["domain"] = "one-rack"
        result = paths.describe(paths.inventory.validate(inv), "central", [7], 1)
        self.assertEqual(result["totals"]["all"]["cross_host_payload_bytes"], 33)
        self.assertEqual(result["totals"]["all"]["cross_domain_payload_bytes"], 0)
        self.assertEqual(result["source_read_payload_bytes_at_storage"], {"selected_sources": 10, "healthy_copy_sources": 11})

    def test_reject_invalid_geometries(self):
        inv = fixture("compact")
        for failed, size, order in [([11, 0], 64, None), ([0], 0, None), ([], 10, None),
                                    ([1], 64, list(range(10))), ([0, 11], 8, [1]*10),
                                    ([2], paths.MAX_FRAGMENT+1, None)]:
            with self.assertRaises(ValueError):
                paths.describe(inv, "helper-return", failed, size, order)

    def test_single_loss_migrates_the_omitted_survivor(self):
        inv = fixture("compact")
        for mode in paths.cases.MODES:
            for omitted in range(1, 12):
                arm = paths.describe(inv, mode, [0], 131072, omit_survivor=omitted)
                self.assertNotIn(omitted, arm["source_order"])
                self.assertEqual(arm["order_is_packaged_case_default"], omitted == 11)
                self.assertEqual([e["from"]["slot"] for e in arm["edges"]
                                  if e["purpose"] == "healthy_read_response"], list(range(1, 12)))
            with self.assertRaises(ValueError):
                paths.describe(inv, mode, [0, 11], 131072, omit_survivor=1)


if __name__ == "__main__":
    unittest.main()

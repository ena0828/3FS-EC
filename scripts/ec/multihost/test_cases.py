"""Offline checks for case scheduling, input bounds and truthful native receipts."""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

import cases
import case_client


def args(*options):
    return cases.arguments(["plan", "--inventory", "unused", "--out", "unused", *options])


class CaseTests(unittest.TestCase):
    def test_write_timeout_query_is_opt_in_for_every_plan_cell(self):
        with tempfile.TemporaryDirectory() as d:
            for label, extra in (("legacy",[]), ("single",["--query-timed-out-write"]),
                                 ("matrix",["--matrix","--query-timed-out-write"])):
                folder = Path(d)/label
                cases.main(["plan","--inventory",str(cases.HERE/"inventory.compact.json"),"--out",str(folder),*extra])
                rows = json.loads((folder/"plan.json").read_bytes())["cells"]
                self.assertTrue(all(row.get("query_timed_out_write", False) == bool(extra) for row in rows))

    def test_write_timeout_requires_exact_exit_and_both_native_responses(self):
        case = object.__new__(cases.Case)
        case.area = case.base = PurePosixPath("/test/case-0000")
        case.inv = {"root":"/test"}
        case.boot = None
        timeout = [{"error_code":2005},{"error_code":2005}]
        for enabled, action, rc, rows, accepted in (
            (True,"pwrite",1,timeout,True), (False,"pwrite",1,timeout,False), (True,"read",1,timeout,False),
            (True,"pwrite",2,timeout,False), (True,"pwrite",1,timeout[:1],False),
            (True,"pwrite",1,[timeout[0],{"error_code":125}],False),
            (True,"pwrite",1,[{"error_code":0},timeout[1]],False)):
            item = case.descriptor("one-"+action,action,"write")
            cmd = dict(label=item["label"],action=action,exit_code=rc,business=rows)
            case.log = {"commands":[]}
            with self.subTest(enabled=enabled, action=action, rows=rows, rc=rc), patch.object(case,"client",create=True) as client:
                client.run.return_value.stdout = json.dumps({"boot":"same","commands":[cmd]}).encode()
                if accepted:
                    self.assertEqual(case.call(item,observe_write_timeout=enabled), [rows])
                else:
                    with self.assertRaises(ValueError):
                        case.call(item,observe_write_timeout=enabled)
                self.assertEqual(case.log["commands"], [cmd])
                if action == "pwrite":
                    self.assertFalse(case.log["write_first_attempt_succeeded"])

    def test_write_query_accepts_only_same_completed_original(self):
        case = object.__new__(cases.Case)
        case.area = PurePosixPath("/lab/cases/run/case-0000")
        case.fixed = {"client_namespace":"ns","session":"s"}
        case.data = b"abc"
        journal = dict(schema=1, kind=2, **case.fixed, operation="write-op", offset_decimal="0",
                       length_decimal="3", sequence_decimal="6", error_code=2005, cleaned_mask_decimal="0",
                       confirmed_prefix_decimal="0", parent_state=1)
        outcome = dict(observed=True, confirmed_prefix_decimal="0", revalidated_prefix_decimal="0",
                       logical_closed=False, logical_complete=False, all_cleanup_complete=False, error_code=2005)
        closed = dict(journal, sequence_decimal="8", error_code=0, cleaned_mask_decimal="1", parent_state=2,
                      confirmed_prefix_decimal="3")
        complete = dict(outcome, logical_closed=True, logical_complete=True, all_cleanup_complete=True,
                        error_code=0, confirmed_prefix_decimal="3", revalidated_prefix_decimal="3")
        digest = "a"*64
        first = {"record_json_sha256":digest}
        query = {"record_json_sha256_before":digest,"record_json_sha256":digest,"exit_code":0}
        for part, change in (("ok",{}), ("journal",{"operation":"changed"}), ("journal",{"client_namespace":"changed"}),
                             ("journal",{"session":"changed"}), ("journal",{"offset_decimal":"2"}),
                             ("journal",{"length_decimal":"4"}), ("journal",{"sequence_decimal":"5"}),
                             ("journal",{"cleaned_mask_decimal":"0"}), ("journal",{"confirmed_prefix_decimal":"2"}),
                             ("outcome",{"observed":False}), ("outcome",{"logical_closed":False}),
                             ("outcome",{"all_cleanup_complete":False}), ("outcome",{"revalidated_prefix_decimal":"2"}),
                             ("call",{"record_json_sha256":"b"*64}), ("call",{"record_json_sha256_before":"b"*64})):
            record = {**closed, **(change if part=="journal" else {})}
            terminal = {**complete, **(change if part=="outcome" else {})}
            case.log = {"commands":[{**query, **(change if part=="call" else {})}]}
            with self.subTest(change=change), patch.object(case,"call",return_value=[[record,terminal]]) as rpc:
                if part == "ok":
                    self.assertEqual(case.reconcile_write([journal,outcome],first),[record,terminal])
                else:
                    with self.assertRaises(ValueError):
                        case.reconcile_write([journal,outcome],first)
                cmd, = rpc.call_args.args
                self.assertEqual(cmd["action"],"query")
                self.assertEqual(cmd["options"],{"run_dir":str(case.area/"write")})
                self.assertEqual(cmd["expected_record_json_sha256"],digest)
                self.assertEqual(rpc.call_count,1)
        for initial, original in (([dict(journal,session="other"),outcome],first),
                                  ([journal,dict(outcome,logical_closed=None)],first),
                                  ([journal,outcome],{"record_json_sha256":None})):
            with self.assertRaises(ValueError), patch.object(case,"call",side_effect=AssertionError("must not query")):
                case.reconcile_write(initial,original)

    def test_client_rejects_changed_write_record_before_issuing_query(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            area=root/"cases"/"run"/"case-0000"
            (area/"write").mkdir(parents=True)
            (area/"write"/"record.json").write_bytes(b"changed")
            item=dict(label="query",action="query",options={"run_dir":str(area/"write")},
                      expected_record_json_sha256="a"*64)
            with self.assertRaisesRegex(ValueError,"changed before"), patch("case_client.subprocess.run") as rpc:
                case_client.run_request(root,area,item)
            rpc.assert_not_called()

    def test_paired_matrix(self):
        plan = args("--matrix", "--repeats", "2", "--foreground-reads", "3")
        cells = cases.schedule(plan)
        self.assertEqual(len(cells), 38)
        for block in range(2):
            group = [x for x in cells if x["block"] == block]
            self.assertEqual({x["failures"] for x in group if x["background"] == "none"}, {0, 1, 2})
            self.assertEqual(len({(x["strategy"], x["failures"], x["window"])
                                  for x in group if x["background"] == "repair"}), 16)
        self.assertEqual(cases.schedule(plan), cells)
        self.assertEqual(len(cases.schedule(args("--matrix"))), 17)

    def test_invalid_options(self):
        for opts in [("--matrix", "--window", "2"), ("--degraded-only", "--failures", "0"),
                     ("--foreground-reads", "0"), ("--qwen-index", "1"), ("--repeats", "0")]:
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                args(*opts)

    def test_parity_losses_and_unsorted_input(self):
        pairs = (("11,0", [0,11], 2049, list(range(1,11)), [12,*range(1,11),13]),
                 ("10,11", [10,11], 3072, list(range(10)), [*range(10),12,13]),
                 ("10", [10], 1024, list(range(10)), [*range(10),12,11]))
        for text, losses, mask, sources, placement in pairs:
            with self.subTest(text=text):
                a = args("--failed-shards", text)
                row = cases.schedule(a)[0]
                self.assertEqual(a.failures, len(losses))
                self.assertEqual(cases.repair_geometry(row), (losses, mask, sources, placement))
        default_row = cases.schedule(args("--failures","2"))[0]
        self.assertEqual(cases.repair_geometry(default_row), ([0,1],3,list(range(2,12)),[12,13,*range(2,12)]))

    def test_explicit_faults_reject_duplicates_and_ambiguous_matrix(self):
        for options in (("--failed-shards","0,0"), ("--failed-shards","12"), ("--failed-shards","-1"),
                        ("--failed-shards","0,1,2"), ("--failed-shards",""), ("--failed-shards","0,"),
                        ("--matrix","--failed-shards","11"), ("--failures","1","--failed-shards","11,0"),
                        ("--failures","0","--failed-shards","11")):
            with self.subTest(options=options), self.assertRaises(ValueError):
                args(*options)

    def test_single_repair_plan_keeps_explicit_source_order(self):
        values = [2,4,6,8,10,1,3,5,7,9]
        choice = ["--strategy","helper-direct","--failed-shards","0,11","--source-order",",".join(map(str,values))]
        plan = cases.schedule(args(*choice))[0]
        self.assertEqual(plan["source_order"], values)
        self.assertEqual(cases.repair_geometry(plan), ([0,11],2049,values,[12,*range(1,11),13]))
        self.assertEqual(cases.schedule(args("--failed-shards","0,11"))[0]["source_order"], list(range(1,11)))
        # Old receipts omit source_order and preserve the original 10-survivor rule.
        self.assertEqual(cases.repair_geometry({"failures":2,"failed_shards":[0,11]})[2], list(range(1,11)))
        with tempfile.TemporaryDirectory() as root:
            out = Path(root) / "plan"
            with patch("cases.Remote", side_effect=AssertionError("no SSH during plan")):
                cases.main(["plan","--inventory",str(cases.HERE/"inventory.compact.json"),"--out",str(out),*choice])
            self.assertEqual(json.loads((out/"plan.json").read_bytes())["cells"][0]["source_order"], values)

    def test_source_order_requires_same_ten_sources_and_active_repair(self):
        valid = "2,4,6,8,10,1,3,5,7,9"
        for options in (("--matrix","--source-order",valid), ("--degraded-only","--source-order",valid),
                        ("--failures","0","--source-order",valid), ("--source-order","1,2"),
                        ("--source-order","1,2,3,4,5,6,7,8,9,9"), ("--source-order","1,2,3,4,5,6,7,8,9,11"),
                        ("--source-order","1,2,3,4,5,6,7,8,9,12"), ("--source-order","0,2,3,4,5,6,7,8,9,10")):
            with self.subTest(options=options), self.assertRaises(ValueError):
                args(*options)

    def test_every_single_loss_can_omit_each_healthy_source(self):
        for failed in range(12):
            for omitted in set(range(12)) - {failed}:
                row, = cases.schedule(args("--failed-shards", str(failed), "--omit-survivor", str(omitted)))
                losses, mask, sources, placement = cases.repair_geometry(row)
                self.assertEqual(losses, [failed])
                self.assertEqual(mask, 1 << failed)
                self.assertEqual(sources, sorted(set(range(12)) - {failed, omitted}))
                self.assertEqual(placement[failed], 12)
                self.assertEqual(placement[omitted], omitted)
                self.assertEqual(row["source_order"], sources)

    def test_omitted_survivor_and_source_order_must_agree(self):
        sources = [11, 10, 9, 8, 7, 6, 5, 4, 3, 2]
        row, = cases.schedule(args("--failed-shards", "0", "--omit-survivor", "1",
                                   "--source-order", ",".join(map(str, sources))))
        self.assertEqual(cases.repair_geometry(row)[2], sources)
        for options in (("--omit-survivor","0"), ("--failures","0","--omit-survivor","1"),
                        ("--failed-shards","0,11","--omit-survivor","1"),
                        ("--matrix","--omit-survivor","1"), ("--degraded-only","--omit-survivor","1"),
                        ("--omit-survivor","1","--source-order","1,2,3,4,5,6,7,8,9,10")):
            with self.subTest(options=options), self.assertRaises(ValueError):
                args(*options)

    def test_native_query_cannot_substitute_canonical_source_order(self):
        sources = [2,4,6,8,10,1,3,5,7,9]
        row = {"failures":2,"failed_shards":[0,11],"source_order":sources,"strategy":"helper-direct","window":2}
        session = {name: name for name in ("client_namespace","inode_decimal","incarnation","session")}
        record = {name: name for name in cases.REPAIR_ID}
        record.update(schema=1, observed=True, published=True, state="Published", output_drained=True,
                      revalidated=True, failure=None, source_released=False, all_cleanup_complete=False,
                      strategy="helper", delivery="direct", window=2, stripe_decimal="0",
                      replacement_mask_decimal="2049", source_order=list(sources), cluster="lab", **session)
        cases.check_repair(record, row, {"cluster_id":"lab"}, session, False)
        with self.assertRaisesRegex(ValueError, "unexpected source_order"):
            cases.check_repair(dict(record,source_order=sorted(sources)), row, {"cluster_id":"lab"}, session, False)

    def test_offline_plan_and_existing_results(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "case"
            cfg = cases.HERE / "inventory.compact.json"
            argv = ["plan", "--inventory", str(cfg), "--out", str(p), "--matrix"]
            with patch("cases.Remote", side_effect=AssertionError("no SSH during plan")):
                self.assertEqual(cases.main(argv), 0)
                self.assertRaises(FileExistsError, cases.main, argv)
            self.assertEqual(len(json.loads((p/"plan.json").read_text())["cells"]), 17)
            self.assertFalse((p/"result.json").exists())

    def test_input_bounds_and_hash(self):
        a = args()
        data, info = cases.payload(a)
        self.assertEqual(len(data), 10*131072)
        self.assertEqual(info["sha256"], hashlib.sha256(data).hexdigest())
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)/"input"
            a.input = p
            for invalid in (b"", b"\0"*10, b"x"*(len(data)+1)):
                p.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    cases.payload(a)
            p.write_bytes(data)
            self.assertEqual(cases.payload(a)[0], data)

    def test_false_terminal_repair_is_rejected(self):
        row = dict(strategy="helper-direct", window=2, failures=2)
        inv = {"cluster_id": "ec_lab"}
        session = dict(inode_decimal="1", incarnation="i", client_namespace="n", session="s")
        value = dict.fromkeys(cases.REPAIR_ID, "fixed")
        value.update(schema=1, observed=True, published=True, state="Published", output_drained=True,
                     revalidated=True, failure=None, source_released=False, all_cleanup_complete=False,
                     strategy="helper", delivery="direct", window=2, stripe_decimal="0",
                     replacement_mask_decimal="3", source_order=list(range(2,12)), cluster="ec_lab", **session)
        cases.check_repair(value,row,inv,session,False)
        parity_row = {**row, "failed_shards": [0,11]}
        parity_receipt = {**value, "replacement_mask_decimal":"2049", "source_order":list(range(1,11))}
        cases.check_repair(parity_receipt,parity_row,inv,session,False)
        self.assertRaises(ValueError, cases.check_repair, value,parity_row,inv,session,False)
        self.assertRaises(ValueError, cases.check_repair, {**parity_receipt, "source_order":list(range(2,12))},
                          parity_row,inv,session,False)
        for change in ({"delivery":"return"}, {"source_released":True}, {"state":"Planned"},
                       {"published":False}, {"output_drained":False}, {"source_order":list(range(10))}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                cases.check_repair({**value, **change},row,inv,session,False)

    def test_conflict_query_and_resume_use_same_immutable_record(self):
        original = {field: "original-" + field for field in cases.REPAIR_ID}
        original.update(state="Missing", revalidated=True, failure=cases.FDB_CONFLICT, window=2,
                        source_order=list(range(2, 12)), delivery="direct", output_drained=False)
        first_clock = {"record_data_sha256": "a" * 64, "exit_code": 1}
        observed = {**original, "failure": None}
        published = {**observed, "state": "Published", "output_drained": True}
        case = object.__new__(cases.Case)
        case.area = PurePosixPath("/test/case-0000")
        case.row = {"conflict_retries": 1}

        def resume(item, observe_conflict):
            self.assertEqual(item["action"], "resume-repair")
            self.assertEqual(item["options"], {"run_dir": "/test/case-0000/repair"})
            self.assertTrue(observe_conflict)
            case.log["commands"].append({**first_clock, "exit_code": 0})
            return [[published]]

        for query, digest, outcome in (
            (observed, "a"*64, "resume"),
            (published, "a"*64, "already-published"),
            ({**observed, "operation": "different"}, "a"*64, "reject"),
            ({**observed, "source_order": list(range(10))}, "a"*64, "reject"),
            (observed, "b"*64, "reject"),
            ({**observed, "failure": {"code": 999}}, "a"*64, "reject"),
            ({**observed, "state": "Aborted"}, "a"*64, "reject"),
        ):
            with self.subTest(outcome=outcome, digest=digest, state=query["state"]):
                case.log = {"commands": [{"record_data_sha256": digest, "exit_code": 0}]}
                with patch.object(case, "one", return_value=query) as check, patch.object(case, "call", side_effect=resume) as retry:
                    if outcome == "reject":
                        with self.assertRaises(ValueError):
                            case.reconcile_repair(original, first_clock)
                    else:
                        self.assertEqual(case.reconcile_repair(original, first_clock), published)
                    check.assert_called_once_with("conflict-query-0", "query-repair", "repair")
                    self.assertEqual(retry.call_count, int(outcome == "resume"))

    def test_only_exact_fdb_conflict_can_enter_reconciliation(self):
        case = object.__new__(cases.Case)
        case.boot = None
        case.base = PurePosixPath("/lab")
        case.area = case.base / "case-0000"
        case.inv = {"root": "/lab"}
        item = case.descriptor("start-repair", "repair", "repair")
        command = dict(label=item["label"], action="repair", exit_code=1, business=[{"failure": cases.FDB_CONFLICT}])
        with patch.object(case, "client", create=True) as client:
            for change, allow, accepts in (
                ({}, True, True), ({}, False, False), ({"exit_code": 2}, True, False),
                ({"business": [{"failure": {"code": 1001, "message": "unrelated conflict"}}]}, True, False),
                ({"business": []}, True, False),
            ):
                case.log = {"commands": []}
                client.run.return_value.stdout = json.dumps({"boot": "same", "commands": [{**command, **change}]}).encode()
                with self.subTest(change=change, allow=allow):
                    if accepts:
                        self.assertEqual(case.call(item, observe_conflict=allow), [command["business"]])
                    else:
                        with self.assertRaises(ValueError):
                            case.call(item, observe_conflict=allow)

    def test_snapshot_matches_discovered_targets(self):
        slots = [12,13,*range(2,12)]
        pool = [dict(node=10001+s, chain=910001+s, target=1100001+s, engine_uuid=f"e{s}",
                     target_incarnation=f"i{s}") for s in slots]
        eps = [dict(shard=i, node_decimal=str(p["node"]), chain_decimal=str(p["chain"]),
                    target_decimal=str(p["target"]), engine_uuid=p["engine_uuid"], target_incarnation=p["target_incarnation"])
               for i,p in enumerate(pool)]
        session = dict(inode_decimal="1", incarnation="i", client_namespace="n", session="s", birth="b")
        info = {"bytes": 3, "sha256": cases.sha(b"abc")}
        r = dict(stripe_decimal="0", revision_decimal="2", logical_length_decimal="3", content_sha256=info["sha256"],
                 endpoints=eps, allocations=[{"shard":i,"allocation":f"a{i}"} for i in range(12)])
        doc = dict(schema=1, kind="ec_tree_read_allocations", scope="captured_read_snapshot", cluster="ec_lab",
                   network_io_performed=False, gc_authorized=False, metadata_observation_only=True, range="r",
                   birth="b", session="s", shard_bytes=131072, object={"inode_decimal":"1","incarnation":"i"},
                   owner={"client_namespace":"n"}, journal={"snapshot_state":"released"},
                   selection={"offset_decimal":"0","requested_length_decimal":"4","readable_length_decimal":"3","stripe_count":1},
                   revisions=[r], slots=[{"kind":"data","stripe_decimal":"0","revision_decimal":"2"}])
        def check(d):
            return cases.check_snapshot(d,session,"r",slots,pool,"ec_lab",info,131072)
        self.assertIs(check(doc), r)
        for change in (dict(node_decimal="10001"),dict(engine_uuid="changed"),dict(target_incarnation="wrong")):
            bad = copy.deepcopy(doc)
            bad["revisions"][0]["endpoints"][0].update(change)
            self.assertRaises(ValueError, check, bad)


if __name__ == "__main__":
    unittest.main()

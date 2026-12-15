from copy import deepcopy
import fcntl
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from native_queue import encode, open_queue
import dispatch_stripe as dispatch
import recover_accepted_repair as controller


class StripeDispatchTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "dispatch.db"
        candidates = list(range(8))
        self.cfg = dict(policy="bounded-stripes-v1", boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                        reference=candidates, repair_ns={str(i): 1 for i in candidates}, scenarios=[0], start_ns=0,
                        paths=[[]] + [[i] for i in candidates], prior=[[[7], 15]], jobs={})
        for i in candidates:
            expect = dict(cluster="example", client_namespace=str(UUID(int=101)), inode_decimal="88",
                          incarnation=str(UUID(int=102)), session=str(UUID(int=103)),
                          stripe_decimal=str(i), replacement_mask_decimal="2049", source_order=list(range(1, 11)),
                          strategy="pipeline", delivery="return", window=2)
            source = dict(revision_decimal=str(i+1), generation_decimal="1", content_sha256="a"*64,
                          endpoint_set_sha256="b"*64)
            self.cfg["jobs"][str(i)] = dict(run_dir=str(self.path.parent / str(i)), expect=expect, source=source)

    def record(self, i, job):
        ids = {key: str(UUID(int=16*i+k)) for k, key in enumerate(
            ("operation", "child", "plan", "source_pin", "captured_root"), start=1)}
        return dict(job["expect"], **ids, captured_epoch_decimal="1", captured_sequence_decimal=str(i+2),
                    schema=1, command="mode4-prepare-repair", failure=None, observed=False, revalidated=False,
                    published=False, state="Missing")

    def manifest(self, i):
        job = self.cfg["jobs"][str(i)]
        expected = job["expect"]
        native = self.record(i, job)
        return dict(schema=1, kind="ec_tree_read_allocations", scope="captured_read_snapshot",
                    cluster=expected["cluster"], session=expected["session"],
                    object={k: expected[k] for k in ("inode_decimal", "incarnation")},
                    owner=dict(client_namespace=expected["client_namespace"]), journal=dict(snapshot_state="active"),
                    root=dict(node=native["captured_root"], epoch_decimal="1", sequence_decimal=str(i+2)),
                    slots=[dict(stripe_decimal=str(i), kind="data", revision_decimal=job["source"]["revision_decimal"])],
                    revisions=[dict(job["source"], stripe_decimal=str(i))])

    def prepared(self, i, job):
        return self.record(i, job), self.manifest(i)

    def receipt(self, i, state):
        prepare = self.record(i, self.cfg["jobs"][str(i)])
        return dict(prepare, command="mode4-query-repair", revalidated=True, observed=state != "Missing",
                    state=state, published=state == "Published", output_drained=state == "Published")

    def test_shared_layout_must_match_before_dispatch_and_after_reopen(self):
        for index, (mode, delivery) in enumerate((("pipeline", "return"), ("helper", "return"), ("helper", "direct"))):
            with self.subTest(mode=mode, delivery=delivery):
                cfg = deepcopy(self.cfg)
                for job in cfg["jobs"].values():
                    job["expect"].update(repair_layout="shared", strategy=mode, delivery=delivery)
                path = self.path.with_suffix("." + str(index))
                def missing_layout(i, job):
                    receipt, snapshot = self.prepared(i, job)
                    del receipt["repair_layout"]
                    return receipt, snapshot
                with open_queue(path, cfg) as queue:
                    with self.assertRaises(ValueError):
                        queue.next_action(prepare=missing_layout)
                    self.assertEqual(queue.db.execute("SELECT count(*) FROM stripe_inputs").fetchone(), (0,))
                    status, i = queue.next_action(recover_prepared=self.prepared)
                    self.assertEqual(status, "dispatch")
                with self.assertRaises(ValueError), open_queue(path, self.cfg):
                    pass
                with open_queue(path, cfg) as queue:
                    self.assertEqual(queue.next_action(), ("query", i))
                    actual = dict(self.receipt(i, "Published"), **cfg["jobs"][str(i)]["expect"])
                    for wrong in ("full", None):
                        other = dict(actual, repair_layout=wrong)
                        if wrong is None:
                            del other["repair_layout"]
                        with self.assertRaises(ValueError):
                            queue.reconcile(lambda _: other, lambda: 1, lambda *_: [])
                    self.assertEqual(queue.db.execute("SELECT outcome FROM actions").fetchone(), (None,))
                    self.assertEqual(queue.reconcile(lambda _: actual, lambda: 1, lambda *_: []), "Published")

    def test_old_sqlite_binding_keeps_its_full_layout_default(self):
        i = 7
        body = encode(self.cfg)
        old, _ = self.prepared(i, self.cfg["jobs"][str(i)])
        binding = {k: old[k] for k in ("operation", "child", "plan", "source_pin",
                                         "captured_root", "captured_epoch_decimal", "captured_sequence_decimal")}
        with sqlite3.connect(self.path) as db:
            db.executescript("""
                CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
                CREATE TABLE actions(file INTEGER PRIMARY KEY, ordinal INTEGER UNIQUE NOT NULL, operation TEXT,
                                     child TEXT, outcome TEXT, observed_ns INTEGER, arrivals TEXT);
                CREATE TABLE stripe_inputs(file INTEGER PRIMARY KEY, operation TEXT UNIQUE NOT NULL, binding TEXT NOT NULL);
            """)
            db.execute("INSERT INTO settings VALUES (1, ?)", (body,))
            db.execute("INSERT INTO actions VALUES (?,0,?,?,NULL,NULL,NULL)", (i, old["operation"], old["child"]))
            db.execute("INSERT INTO stripe_inputs VALUES (?,?,?)", (i, old["operation"], encode(binding)))
        with open_queue(self.path, self.cfg) as queue:
            self.assertEqual(queue.next_action(), ("query", i))
            original = self.receipt(i, "Published")
            self.assertNotIn("repair_layout", original)
            with self.assertRaises(ValueError):
                queue.reconcile(lambda _: dict(original, repair_layout="shared"), lambda: 1, lambda *_: [])
            self.assertEqual(queue.reconcile(lambda _: original, lambda: 1, lambda *_: []), "Published")
            self.assertEqual(queue.db.execute("SELECT value FROM settings").fetchone(), (body,))

    def enable_adaptive(self):
        self.cfg.update(policy="adaptive-stripes-v2", marginal_work={str(i): i + 1 for i in range(8)},
                        service_class={str(i): i % 2 for i in range(8)},
                        repair_ns={str(i): 100 for i in range(8)})

    def test_weighted_dispatch_survives_reopen_without_service_samples(self):
        self.cfg.update(policy="weighted-stripes-v1", marginal_work={str(i): 1 for i in range(8)})
        self.cfg["marginal_work"]["3"] = 50
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(self.prepared), ("dispatch", 3))
            self.assertEqual(q.reconcile(lambda _: self.receipt(3, "Published"), lambda: 100,
                                         lambda *_: [(i, [2]) for i in range(40)]), "Published")
            plan = q.restore().decide(100)
            self.assertEqual(plan["selected"], 2)
            self.assertEqual(plan["predicted_ns"], [1] * 8)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.restore().decide(100), plan)
            self.assertEqual(q.next_action(self.prepared), ("dispatch", 2))
        with self.assertRaises(ValueError), open_queue(self.path, {**self.cfg, "policy": "bounded-stripes-v1"}):
            pass

    def test_adaptive_reopen_replays_only_published_observations(self):
        self.enable_adaptive()
        for job in self.cfg["jobs"].values():
            job["expect"]["repair_layout"] = "shared"
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(self.prepared), ("dispatch", 7))
            no_clock = lambda: self.fail("unconfirmed publication cannot advance the clock")
            self.assertEqual(q.reconcile(lambda _: self.receipt(7, "Planned"), no_clock, None), "Planned")
            self.assertEqual(q.reconcile(lambda _: dict(self.receipt(7, "Published"), output_drained=False),
                                         no_clock, None), "awaiting-output")
            self.assertFalse(q.restore().delays)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("query", 7))
            self.assertEqual(q.reconcile(lambda _: self.receipt(7, "Published"), lambda: 400,
                                         lambda *_: [(i, [2]) for i in range(40)]), "Published")
            plan = q.restore().decide(400)
            self.assertEqual(plan["selected"], 2)
            self.assertEqual(plan["predicted_ns"], [100, 200] * 4)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.restore().decide(400), plan)
            self.assertEqual(q.next_action(self.prepared), ("dispatch", 2))
        for key, value in (("policy", "bounded-stripes-v1"),
                           ("marginal_work", self.cfg["repair_ns"]),
                           ("service_class", {**self.cfg["service_class"], "1": 3})):
            with self.assertRaises(ValueError), open_queue(self.path, {**self.cfg, key: value}):
                pass
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("query", 2))

    def test_replay_against_same_inode_and_against_same_stripe(self):
        completed = []
        for ordinal in range(8):
            with open_queue(self.path, self.cfg) as q:
                action, i = q.next_action(self.prepared)
                self.assertEqual(action, "dispatch")
                if not ordinal:
                    self.assertEqual(i, 7)
            with open_queue(self.path, self.cfg) as q:
                self.assertEqual(q.next_action(), ("query", i))
                def reconcile(receipt):
                    return q.reconcile(lambda _: receipt, lambda: ordinal+1, lambda a,b: [])
                current = self.receipt(i, "Published")
                self.assertEqual(reconcile(self.receipt(i, "Missing")), "Missing")
                self.assertEqual(reconcile(self.receipt(i, "Planned")), "Planned")
                self.assertEqual(reconcile(dict(current, output_drained=False)), "awaiting-output")
                with self.assertRaises(ValueError):
                    reconcile(dict(current, output_drained=1))
                if completed:
                    with self.assertRaises(ValueError):
                        reconcile(self.receipt(completed[0], "Published"))
                for field in ("operation", "child", "plan", "source_pin", "captured_root",
                              "captured_sequence_decimal", "captured_epoch_decimal"):
                    with self.subTest(field=field), self.assertRaises(ValueError):
                        reconcile(dict(current, **{field: str(UUID(int=999)) if "decimal" not in field else "99"}))
                self.assertEqual(q.restore().completed, completed)
                self.assertEqual(reconcile(current), "Published")
                completed.append(i)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("finished", None))
            self.assertEqual(q.restore().completed, completed)

    def test_interruption_before_binding_is_recoverable_only_with_unused_original(self):
        def interrupted(i, job):
            raise InterruptedError("no output from prepare")
        with open_queue(self.path, self.cfg) as q:
            with self.assertRaises(InterruptedError):
                q.next_action(interrupted)
        with open_queue(self.path, self.cfg) as q:
            action, i = q.next_action()
            self.assertEqual(action, "unbound")
            with self.assertRaises(ValueError):
                q.reconcile(lambda _: self.receipt(i, "Published"), lambda: 1, lambda a,b: [])
            with self.assertRaises(ValueError):
                q.next_action(recover_prepared=lambda i,job: (self.receipt(i, "Published"), self.manifest(i)))
            self.assertEqual(q.next_action(recover_prepared=lambda i,job: None), ("unbound", i))
            self.assertEqual(q.next_action(recover_prepared=lambda i,job: (self.receipt(i, "Missing"), self.manifest(i))),
                             ("dispatch", i))
            self.assertEqual(q.next_action(), ("query", i))

    def test_malformed_preparations_never_grant_submission(self):
        with open_queue(self.path, self.cfg) as q:
            with self.assertRaises(ValueError):
                q.next_action()
            for field, value in (("schema", True), ("revalidated", True), ("failure", {}), ("observed", True),
                                 ("window", True), ("state", "Planned"), ("command", "mode4-repair"),
                                 ("journal_data_complete", True), ("output_closing", True), ("source_released", 0),
                                 ("captured_root", str(UUID(int=0))), ("captured_epoch_decimal", "01"),
                                 ("captured_sequence_decimal", str(1 << 64)), ("source_pin", None)):
                def malformed(i, job):
                    return dict(self.record(i, job), **{field: value}), self.manifest(i)
                with self.subTest(field=field), self.assertRaises(ValueError):
                    q.next_action(malformed, malformed)
            self.assertEqual(q.next_action()[0], "unbound")

    def test_missing_repair_with_progress_cannot_bind_retire_or_advance_a_reservation(self):
        with open_queue(self.path, self.cfg) as q:
            action, i = q.next_action(lambda *_: None)
            self.assertEqual(action, "unbound")
            original = self.receipt(i, "Missing")
            newer, snapshot = self.newer(i)
            invalid = (("journal_data_complete", True), ("journal_data_complete", 0),
                       ("journal_data_complete", None), ("output_closing", True), ("output_drained", True),
                       ("source_released", True), ("all_cleanup_complete", True))

            def never(*_):
                self.fail("an inconsistent receipt cannot advance the request boundary")

            for key, value in invalid:
                fields = {key: value}
                with self.subTest(key=key, value=value):
                    with self.assertRaises(ValueError):
                        q.next_action(recover_prepared=lambda *_: (dict(original, **fields), self.manifest(i)))
                    with self.assertRaises(ValueError):
                        q.supersede_unbound(lambda *_: (dict(newer, **fields), snapshot), never, never)
                    self.assertEqual(q.next_action(), ("unbound", i))
            self.assertEqual(q.next_action(recover_prepared=lambda *_: (original, self.manifest(i))), ("dispatch", i))
            for key, value in invalid:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    q.reconcile(lambda _: dict(original, **{key: value}), never, never)
            self.assertEqual(q.reconcile(lambda _: dict(original, journal_data_complete=False), never, never),
                             "Missing")
            self.assertEqual(q.next_action(), ("query", i))
            self.assertEqual(q.restore().boundary, 0)

    def test_revision_frozen_at_enrollment_even_after_other_stripes_change_root(self):
        with open_queue(self.path, self.cfg) as q:
            for section, key in (("object", "incarnation"), ("root", "node"), ("root", "epoch_decimal"),
                                 ("root", "sequence_decimal"), ("slots", "kind"), ("revisions", "revision_decimal"),
                                 ("revisions", "generation_decimal"), ("revisions", "endpoint_set_sha256"),
                                 ("revisions", "content_sha256")):
                def changed(i, job):
                    receipt, manifest = self.prepared(i, job)
                    target = manifest[section]
                    if isinstance(target, list):
                        target = target[0]
                    target[key] = "different"
                    return receipt, manifest
                with self.subTest(key=key), self.assertRaises(ValueError):
                    q.next_action(changed, changed)
            self.assertEqual(q.next_action()[0], "unbound")
            self.assertEqual(q.next_action(recover_prepared=self.prepared)[0], "dispatch")

    def test_duplicate_target_rejected_even_with_another_session(self):
        cfg = deepcopy(self.cfg)
        cfg["jobs"]["2"]["expect"].update(stripe_decimal="1", session="other")
        with self.assertRaises(ValueError), open_queue(self.path, cfg):
            pass
        self.assertFalse(self.path.exists())

    def newer(self, i, *, revision="80", generation="2", content="c", state="Missing"):
        manifest = self.manifest(i)
        manifest["slots"][0]["revision_decimal"] = revision
        manifest["revisions"][0].update(revision_decimal=revision, generation_decimal=generation,
                                        content_sha256=content*64)
        return self.receipt(i, state), manifest

    def accepted_snapshots(self, i):
        old = self.manifest(i)
        old["root"]["visible_length_decimal"] = str(8 * 10 * 4096)
        old["owner"]["uid_decimal"] = "1000"
        old.update(range=str(UUID(int=910)), birth=str(UUID(int=911)), shard_bytes=4096)
        new = deepcopy(old)
        new["range"] = str(UUID(int=912))
        new["root"].update(node=str(UUID(int=913)), sequence_decimal="80")
        new["slots"][0]["revision_decimal"] = "90"
        new["revisions"][0].update(revision_decimal="90", generation_decimal="2", content_sha256="c"*64)
        for manifest, first_id in ((old, 512), (new, 600)):
            row = manifest["revisions"][0]
            row["allocations"] = [dict(version=1, object=manifest["object"]["incarnation"], stripe_decimal=str(i),
                                       generation_decimal=row["generation_decimal"], shard=k,
                                       allocation=str(UUID(int=first_id+k))) for k in range(12)]
        return old, new

    def accepted_query(self, i, state="Planned", drained=False, released=False):
        return dict(self.receipt(i, state), output_drained=drained, source_released=released,
                    all_cleanup_complete=drained and released)

    def _dispatcher(self, *, helper=False):
        self.enable_adaptive()
        for i, job in self.cfg["jobs"].items():
            path = self.path.parent / ("source-" + i)
            old, _ = self.accepted_snapshots(int(i))
            old.update(metadata_observation_only=True, gc_authorized=False)
            path.write_text(encode(old))
            job.update(source_export=str(path), session_run_dir=str(self.path.parent / "session"))
            if helper:
                job["expect"].update(strategy="helper", delivery="direct", repair_layout="shared")
        args = SimpleNamespace(database=self.path, initialize=True, list_cleanup=False, settle=None,
                               inspect_reservation=None, current=None,
                               registration=self.path.parent / "batch",
                               arrivals=self.path.parent / "requests", file_cli="unused", client_config="unused")
        args.registration.write_text(encode(self.cfg))
        args.arrivals.write_text("[]")
        self.assertEqual(dispatch.step(args), ("registered", None))
        args.initialize = False
        return args

    def _query(self, state="Missing", **changes):
        record = self.accepted_query(7, state, state == "Published")
        record["output_closing"] = False
        record.update(changes)
        return record

    def test_unpublished_run_names_cannot_register_or_replay(self):
        args = self._dispatcher()
        args.initialize = True
        job = self.cfg["jobs"]["7"]
        names = [f".pending-repair-12345678-1234-4abc-{variant}def-123456789abc" for variant in "89ab"]
        for index, name in enumerate(names + ["run/", "run/.", "run\0extra"]):
            with self.subTest(name=name), patch.object(dispatch, "native") as cli:
                args.database = self.path.parent / f"staging-{index}.db"
                job["run_dir"] = str(self.path.parent) + "/" + name
                args.registration.write_text(encode(self.cfg))
                with self.assertRaises(ValueError):
                    dispatch.step(args)
                cli.assert_not_called()
                self.assertFalse(args.database.exists())

        # Recreate a prior registration with the same name on disk and in the input.
        job["run_dir"] = str(self.path.parent / names[0])
        args.registration.write_text(encode(self.cfg))
        args.database, args.initialize = self.path, False
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE settings SET value=? WHERE id=1", (encode(self.cfg),))
        db.close()
        with patch.object(dispatch, "native") as cli, self.assertRaisesRegex(ValueError, "unpublished"):
            dispatch.step(args)
        cli.assert_not_called()
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM actions").fetchone(), (0,))
        db.close()

    def test_non_staging_run_names_remain_usable(self):
        args = self._dispatcher()
        names = (".pending-repair-debug",
                 ".pending-repair-12345678-1234-4ABC-8def-123456789abc",
                 ".pending-repair-12345678-1234-3abc-8def-123456789abc",
                 ".pending-repair-12345678-1234-4abc-7def-123456789abc",
                 ".pending-repair-12345678-1234-4abc-cdef-123456789abc",
                 ".pending-repair-1234567812344abc8def123456789abc",
                 ".pending-repair-12345678-1234-4abc-8def-123456789abc.old",
                 r"other\.pending-repair-12345678-1234-4abc-8def-123456789abc")
        for i, name in enumerate(names):
            self.cfg["jobs"][str(i)]["run_dir"] = str(self.path.parent / name)
        args.registration.write_text(encode(self.cfg))
        args.database, args.initialize = self.path.parent / "similar.db", True
        self.assertEqual(dispatch.step(args), ("registered", None))
        with open_queue(args.database, self.cfg, create=False) as q:
            with self.assertRaisesRegex(ValueError, "preparation callback"):
                q.next_action()
            self.assertEqual(q.next_action(prepare=lambda *_: None), ("unbound", 7))
        with open_queue(args.database, self.cfg, create=False) as q:
            self.assertEqual(q.next_action(), ("unbound", 7))
            self.assertEqual(q.next_action(recover_prepared=self.prepared), ("dispatch", 7))
        with open_queue(args.database, self.cfg, create=False) as q:
            self.assertEqual(q.next_action(), ("query", 7))

    def test_command_rejects_invalid_geometry_before_creating_a_database(self):
        args = self._dispatcher()
        args.initialize = True
        args.database = self.path.parent / "next.db"
        for key, invalid in (("replacement_mask_decimal", "02049"), ("replacement_mask_decimal", "7"),
                             ("replacement_mask_decimal", "4096"), ("replacement_mask_decimal", "0"),
                             ("source_order", list(range(10))), ("source_order", [1] * 10),
                             ("source_order", [True] + list(range(2, 11))), ("source_order", list(range(1, 10))),
                             ("window", True), ("window", 0), ("window", 5), ("delivery", "direct")):
            cfg = deepcopy(self.cfg)
            cfg["jobs"]["0"]["expect"][key] = invalid
            args.registration.write_text(encode(cfg))
            with self.subTest(key=key, value=invalid), self.assertRaises(ValueError):
                dispatch.step(args)
            self.assertFalse(args.database.exists())
        args.registration.write_text(encode(self.cfg))
        self.assertEqual(dispatch.step(args), ("registered", None))

    def test_malformed_export_never_creates_an_orphan_preparation(self):
        args = self._dispatcher()
        path = Path(self.cfg["jobs"]["7"]["source_export"])
        table = json.loads(path.read_bytes())
        incomplete = deepcopy(table)
        incomplete["revisions"][0]["allocations"].pop()
        for invalid in (None, dict(table, network_io_performed=True), dict(table, range=str(UUID(int=0))),
                        dict(table, session=str(UUID(int=200))), incomplete):
            path.write_text(encode(invalid))
            with patch.object(dispatch, "native") as cli, self.assertRaises(ValueError):
                dispatch.step(args)
            cli.assert_not_called()
            with open_queue(self.path, self.cfg) as q:
                self.assertEqual(q.next_action(), ("unbound", 7))
        path.write_text(encode(table))
        with patch.object(dispatch, "native", return_value=None) as cli:
            self.assertEqual(dispatch.step(args), ("unbound", 7))
            self.assertEqual([c.args[2] for c in cli.call_args_list], ["mode4-prepare-repair"])

    def test_ambiguous_json_does_not_register_or_revalidate(self):
        args = self._dispatcher()
        args.initialize = True
        args.database = self.path.parent / "other.db"
        args.registration.write_text('{"jobs":{},' + args.registration.read_text()[1:])
        with self.assertRaisesRegex(ValueError, "duplicate field"):
            dispatch.step(args)
        self.assertFalse(args.database.exists())
        output = b'{"command":"unused","command":"mode4-query-repair"}\n'
        with patch.object(controller.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=output)), \
                self.assertRaisesRegex(ValueError, "duplicate field"):
            controller.native(args, "/unused", "mode4-query-repair")

    def _unbound_inspection(self):
        args = self._dispatcher(helper=True)
        with patch.object(dispatch, "native", return_value=None):
            self.assertEqual(dispatch.step(args), ("unbound", 7))
        args.inspect_reservation = 7
        args.current = self.path.parent / "active"
        old, new = self.accepted_snapshots(7)
        new.update(metadata_observation_only=True, gc_authorized=False)
        args.current.write_text(encode(new))
        receipt = self._query(captured_root=new["root"]["node"], captured_sequence_decimal="80")
        return args, old, new, receipt

    def test_unsubmitted_neighbour_change_binds_only_then_rechecks_before_resume(self):
        args, old, changed, missing = self._unbound_inspection()
        changed.update(slots=old["slots"], revisions=old["revisions"])
        args.current.write_text(encode(changed))
        published = self._query("Published", captured_root=missing["captured_root"], captured_sequence_decimal="80")
        with patch.object(dispatch, "native", side_effect=[missing, missing, None, published]) as cli:
            for _ in range(2):
                self.assertEqual(dispatch.step(args), ("bound", 7))
            self.assertEqual(cli.call_count, 1)
            with open_queue(self.path, self.cfg) as q:
                self.assertEqual(q.restore().boundary, 0)
                self.assertEqual(q._saved_input(7)[1]["root"], changed["root"])
            args.inspect_reservation = args.current = None
            self.assertEqual(dispatch.step(args), ("Published", 7))
            self.assertEqual([c.args[2] for c in cli.call_args_list],
                             ["mode4-query-repair"] * 2 + ["mode4-resume-repair", "mode4-query-repair"])

    def test_unsubmitted_revision_change_never_submits_or_closes_and_replays_full_proof(self):
        args, _, new, missing = self._unbound_inspection()
        args.arrivals.write_text(encode([[0, [3]], [11, []], [12, [7]]]))
        with patch.object(dispatch, "native", return_value=missing) as cli, \
                patch.object(controller.time, "monotonic_ns", return_value=12):
            for _ in range(2):
                self.assertEqual(dispatch.step(args), ("Superseded", 7))
            self.assertEqual([c.args[2] for c in cli.call_args_list], ["mode4-query-repair"])
        with open_queue(self.path, self.cfg) as q:
            p = q.restore()
            self.assertEqual((p.superseded, p.completed, p.observations, p.boundary), ([7], [], 2, 12))
            self.assertIsNone(q._saved_binding(7))
            self.assertEqual(q.pending_cleanup(), [])
            row = q.db.execute("SELECT evidence FROM supersessions WHERE file=7").fetchone()
            proof = json.loads(row[0])
            self.assertEqual(proof["current"], new)
            proof["original"]["revisions"][0]["allocations"].pop()
            with q.db:
                q.db.execute("UPDATE supersessions SET evidence=?", (encode(proof),))
        with self.assertRaisesRegex(ValueError, "twelve distinct"), open_queue(self.path, self.cfg):
            pass

    def test_inspection_cannot_retire_a_journal_after_ambiguous_or_accepted_work(self):
        args, _, _, missing = self._unbound_inspection()
        with patch.object(dispatch, "native", side_effect=[None, dict(missing, revalidated=False),
                                                          dict(missing, failure={"code": 76})]):
            for _ in range(3):
                self.assertEqual(dispatch.step(args), ("unknown", 7))
        for key, val in (("schema", True), ("state", "Planned"), ("observed", True), ("output_closing", True),
                         ("published", True), ("output_drained", True), ("source_released", True),
                         ("journal_data_complete", True), ("journal_data_complete", 0), ("journal_data_complete", None),
                         ("all_cleanup_complete", True), ("captured_root", str(UUID(int=2000))),
                         ("command", "mode4-prepare-repair"), ("stripe_decimal", "3")):
            with self.subTest(key=key), patch.object(dispatch, "native", return_value=dict(missing, **{key: val})), \
                    self.assertRaises(ValueError):
                dispatch.step(args)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("unbound", 7))
            self.assertEqual(q.restore().boundary, 0)

    def test_inspection_requires_two_consistent_native_snapshots_and_correct_candidate(self):
        args, old, new, missing = self._unbound_inspection()
        args.inspect_reservation = 0
        with patch.object(dispatch, "native") as cli, self.assertRaises(ValueError):
            dispatch.step(args)
        cli.assert_not_called()
        args.inspect_reservation = 7
        for attr, value in (("range", old["range"]), ("gc_authorized", True),
                            ("metadata_observation_only", False), ("birth", str(UUID(int=1888))),
                            ("journal", {"snapshot_state": "released"})):
            args.current.write_text(encode(dict(new, **{attr: value})))
            with self.subTest(attr=attr), patch.object(dispatch, "native", return_value=missing), \
                    self.assertRaises(ValueError):
                dispatch.step(args)
        new["revisions"][0]["allocations"][0]["allocation"] = old["revisions"][0]["allocations"][0]["allocation"]
        args.current.write_text(encode(new))
        with patch.object(dispatch, "native", return_value=missing), self.assertRaises(ValueError):
            dispatch.step(args)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("unbound", 7))

    def test_inspection_persists_neither_observation_nor_retirement_after_commit_failure(self):
        args, _, _, missing = self._unbound_inspection()
        with open_queue(self.path, self.cfg) as q, q.db:
            q.db.execute("""CREATE TRIGGER deny_evidence BEFORE INSERT ON supersessions
                BEGIN SELECT RAISE(ABORT, 'injected rejection'); END""")
        with patch.object(dispatch, "native", return_value=missing), self.assertRaises(sqlite3.IntegrityError):
            dispatch.step(args)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("unbound", 7))
            self.assertEqual(q.restore().boundary, 0)
            q.db.execute("DROP TRIGGER deny_evidence")
        with patch.object(dispatch, "native", return_value=missing):
            self.assertEqual(dispatch.step(args), ("Superseded", 7))

    def test_dispatch_rechecks_the_original_journal_even_after_a_success_reply(self):
        args = self._dispatcher(helper=True)
        args.reuse_confirmed_prefix = args.verified_padding = True
        args.client_read_order = "block-first"
        job = self.cfg["jobs"]["7"]
        args.arrivals.write_text(encode([[0, [3]], [11, [0]], [12, [1]]]))
        prepared = self.record(7, job)
        replies = [prepared, self._query(), dict(prepared, published=True), None]
        with patch.object(dispatch, "native", side_effect=replies) as cli:
            self.assertEqual(dispatch.step(args), ("unknown", 7))
            self.assertEqual([c.args[2] for c in cli.call_args_list], [
                "mode4-prepare-repair", "mode4-query-repair", "mode4-resume-repair", "mode4-query-repair"])
            self.assertEqual({c.args[1] for c in cli.call_args_list}, {job["run_dir"]})
            # Mixed queues may enable all three. Only prefix reuse applies to direct delivery.
            self.assertEqual([c.kwargs for c in cli.call_args_list[1:]], [{}, {"repair_reuse_prefix": "true"}, {}])
            self.assertEqual(cli.call_args_list[0].kwargs, dict(
                session_run_dir=job["session_run_dir"], repair_layout="shared", repair_delivery="direct",
                repair_stripe_decimal="7", repair_mode="helper", repair_mask_decimal="2049",
                repair_window_decimal=2, repair_source_order="1,2,3,4,5,6,7,8,9,10"))
        with patch.object(controller.time, "monotonic_ns", return_value=12), \
                patch.object(dispatch, "native", return_value=self._query("Published")) as cli:
            self.assertEqual(dispatch.step(args), ("Published", 7))
            cli.assert_called_once_with(args, job["run_dir"], "mode4-query-repair")
        with open_queue(self.path, self.cfg, create=False) as q:
            replay = q.restore()
            self.assertEqual((replay.completed, replay.observations, replay.last_observation), ([7], 2, 11))
            stream = dispatch.RequestStream(q, args.arrivals)
            end = stream.receipt_time()
            self.assertEqual(stream.arrivals(12, end), [[12, [1]]])
            args.arrivals.write_text("[]")
            end = stream.receipt_time()
            with self.assertRaisesRegex(ValueError, "before the confirmed boundary"):
                stream.arrivals(12, end)

    def test_dispatch_recovers_unbound_only_with_unused_original_and_resumes_planned(self):
        args = self._dispatcher()
        job = self.cfg["jobs"]["7"]
        with patch.object(dispatch, "native", return_value=None) as cli:
            self.assertEqual(dispatch.step(args), ("unbound", 7))
            self.assertNotIn("repair_delivery", cli.call_args.kwargs)
        Path(job["run_dir"]).mkdir()
        with patch.object(dispatch, "native", return_value=self._query("Planned")) as cli:
            with self.assertRaisesRegex(ValueError, "unused native"):
                dispatch.step(args)
            cli.assert_called_once_with(args, job["run_dir"], "mode4-query-repair")
        with patch.object(dispatch, "native", side_effect=[self._query(), None]):
            self.assertEqual(dispatch.step(args), ("unknown", 7))
        with patch.object(dispatch, "native", side_effect=[self._query("Planned"), None,
                                                           self._query("Published")]) as cli:
            self.assertEqual(dispatch.step(args), ("Published", 7))
            self.assertTrue(all(not c.kwargs for c in cli.call_args_list))
            self.assertEqual([c.args[2] for c in cli.call_args_list],
                             ["mode4-query-repair", "mode4-resume-repair", "mode4-query-repair"])

    def test_dispatch_options_follow_bound_strategy_and_never_replace_publication_evidence(self):
        args = self._dispatcher()
        args.reuse_confirmed_prefix = args.verified_padding = True
        args.client_read_order = "staggered"
        prefix = {"repair_reuse_prefix": "true"}
        padding = {"verified_padding": "true"}
        order = {"repair_client_read_order": "staggered"}
        for mode, delivery, full, shared in (
                ("central", "return", {}, padding),
                ("pipeline", "return", prefix | order, prefix | order | padding),
                ("helper", "return", {}, {}),
                ("helper", "direct", prefix, prefix)):
            job = dict(strategy=mode, delivery=delivery)
            for layout, want in ((None, full), ("full", full), ("shared", shared)):
                with self.subTest(mode=mode, delivery=delivery, layout=layout):
                    if layout:
                        job["repair_layout"] = layout
                    self.assertEqual(dispatch._resume_options(args, job), want)
                    self.assertEqual(dispatch._resume_options(SimpleNamespace(), job), {})
        job = self.cfg["jobs"]["7"]
        with open_queue(self.path, self.cfg, create=False) as q:
            q.next_action(lambda i, j: (self.record(i, j), self.accepted_snapshots(i)[0]))
        with patch.object(dispatch, "native", side_effect=[self._query("Planned"), self._query("Published"), None]) as cli:
            self.assertEqual(dispatch.step(args), ("unknown", 7))
            self.assertEqual([c.args[1] for c in cli.call_args_list], [job["run_dir"]] * 3)
            self.assertEqual([c.kwargs for c in cli.call_args_list], [{}, prefix | order, {}])
        with open_queue(self.path, self.cfg, create=False) as q:
            replay = q.restore()
            self.assertEqual((replay.inflight, replay.completed), (7, []))
        args.reuse_confirmed_prefix = args.verified_padding = False
        args.client_read_order = None
        with patch.object(dispatch, "native", return_value=self._query("Published")) as cli:
            self.assertEqual(dispatch.step(args), ("Published", 7))
            cli.assert_called_once_with(args, job["run_dir"], "mode4-query-repair")

    def test_driver_waits_without_local_transfer_evidence_and_never_resumes_a_substituted_journal(self):
        args = self._dispatcher()
        with open_queue(self.path, self.cfg) as q:
            q.next_action(lambda i, job: (self.record(i, job), self.accepted_snapshots(i)[0]))
        for rec, status in ((None, "unknown"), (self._query("Planned", revalidated=False), "unknown"),
                            (self._query("Planned", output_closing=True), "Planned"),
                            (self._query("Planned", output_closing=True, output_drained=True), "Planned"),
                            (self._query("Planned", output_closing=True, journal_data_complete=False), "Planned"),
                            (self._query("Planned", output_drained=True, journal_data_complete=True), "Planned"),
                            (self._query("Published", output_drained=False), "awaiting-output")):
            with patch.object(dispatch, "native", return_value=rec) as cli:
                self.assertEqual(dispatch.step(args), (status, 7))
                self.assertEqual(cli.call_count, 1)
        for bad in (self._query("Missing", output_drained=True), self._query("Missing", output_closing=None),
                    self._query("Missing", journal_data_complete=True),
                    self._query("Planned", output_closing=True, journal_data_complete=1),
                    self._query("Planned", output_closing=True, journal_data_complete=True, captured_epoch_decimal="2"),
                    self._query("Missing", captured_sequence_decimal="33"),
                    self._query("Planned", source_released=True), self._query("Published", all_cleanup_complete=True)):
            with patch.object(dispatch, "native", return_value=bad) as cli:
                with self.assertRaises(ValueError):
                    dispatch.step(args)
                self.assertEqual(cli.call_count, 1)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.begin_accepted_close(lambda _: self.accepted_query(7),
                             lambda *_: (None, self.accepted_snapshots(7)[1])), "close-debt")
        with patch.object(dispatch, "native") as cli:
            self.assertEqual(dispatch.step(args), ("query-close", 7))
            cli.assert_not_called()

    def test_durable_transfer_survives_both_prepublication_drain_points_and_lost_replies(self):
        args = self._dispatcher(helper=True)
        with open_queue(self.path, self.cfg) as q:
            q.next_action(lambda i, job: (self.record(i, job), self.accepted_snapshots(i)[0]))
        run = self.cfg["jobs"]["7"]["run_dir"]
        for drained in (False, True):
            before = self._query("Planned", output_closing=True, output_drained=drained, journal_data_complete=True)
            replies = [before, None, self._query("Published") if drained else None]
            with patch.object(dispatch, "native", side_effect=replies) as cli:
                self.assertEqual(dispatch.step(args), ("Published" if drained else "unknown", 7))
                self.assertEqual([(c.args[1], c.args[2]) for c in cli.call_args_list],
                                 [(run, "mode4-query-repair"), (run, "mode4-resume-repair"), (run, "mode4-query-repair")])
            with open_queue(self.path, self.cfg, create=False) as q:
                self.assertEqual(q.restore().completed, [7] if drained else [])
                self.assertEqual(q.pending_cleanup(), [7] if drained else [])

    def test_persisted_close_preempts_a_completed_transfer_before_publication(self):
        args = self._dispatcher()
        with open_queue(self.path, self.cfg) as q:
            q.next_action(lambda i, job: (self.record(i, job), self.accepted_snapshots(i)[0]))
            evidence = self._query("Planned", output_closing=True, output_drained=True, journal_data_complete=True)
            self.assertEqual(q.begin_accepted_close(lambda _: evidence,
                             lambda *_: (None, self.accepted_snapshots(7)[1])), "close-debt")
        with patch.object(dispatch, "native") as cli:
            self.assertEqual(dispatch.step(args), ("query-close", 7))
            cli.assert_not_called()

    def test_conflicting_or_incomplete_request_log_preserves_publication_for_requery(self):
        args = self._dispatcher()
        with open_queue(self.path, self.cfg) as q:
            q.next_action(lambda i, job: (self.record(i, job), self.accepted_snapshots(i)[0]))
        with patch.object(dispatch, "native", return_value=self._query("Published")) as cli:
            with args.arrivals.open("rb") as producer:
                fcntl.flock(producer, fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    dispatch.step(args)
            for events in ("[", "{}", "[[10,[]],[9,[]]]", "[[true,[]]]", "[[1,[22]]]"):
                args.arrivals.write_text(events)
                with self.assertRaises(ValueError):
                    dispatch.step(args)
            with open_queue(self.path, self.cfg, create=False) as q:
                self.assertEqual(q.next_action(), ("query", 7))
                self.assertEqual(q.restore().observations, 0)
            args.arrivals.write_text("[[10,[3]]]")
            self.assertEqual(dispatch.step(args), ("Published", 7))
            self.assertEqual([c.args[2] for c in cli.call_args_list], ["mode4-query-repair"] * 7)

    def test_driver_rejects_lost_registration_and_invalid_saved_allocations(self):
        args = self._dispatcher()
        with self.assertRaises(FileNotFoundError), open_queue(self.path.parent / "absent", self.cfg, create=False):
            pass
        with open_queue(self.path, self.cfg) as q:
            q.next_action(lambda i, job: (self.record(i, job), self.accepted_snapshots(i)[0]))
            body, = q.db.execute("SELECT binding FROM stripe_inputs").fetchone()
            record = json.loads(body)
            record["source_snapshot"]["revisions"][0]["allocations"].pop()
            with q.db:
                q.db.execute("UPDATE stripe_inputs SET binding=?", (encode(record),))
        with self.assertRaisesRegex(ValueError, "twelve distinct"):
            dispatch.step(args)

    def test_cleanup_never_repeats_a_lost_close_after_terminal_query(self):
        args = self._dispatcher(helper=True)
        first = self._query("Published")
        final = dict(first, all_cleanup_complete=True, source_released=True)
        with open_queue(self.path, self.cfg) as q:
            _, f = q.next_action(self.prepared)
            self.assertEqual(q.reconcile(lambda _: first, lambda: 100, lambda *_: [[30, [7]]]), "Published")
            _, other = q.next_action(self.prepared)
            before = q.db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall()
        args.arrivals = None
        args.list_cleanup = True
        self.assertEqual(dispatch.step(args), ("cleanup-list", [f]))
        args.list_cleanup = False
        args.settle = f
        with patch.object(dispatch, "native", side_effect=[first, final, None]) as cli:
            self.assertEqual(dispatch.step(args), ("unknown", f))
            self.assertEqual([c.args[2] for c in cli.call_args_list],
                             ["mode4-query-repair", "mode4-close-repair-debt", "mode4-query-repair"])
            self.assertEqual({c.args[1] for c in cli.call_args_list}, {self.cfg["jobs"][str(f)]["run_dir"]})
        with patch.object(dispatch, "native", side_effect=[final]) as cli:
            self.assertEqual(dispatch.step(args), ("settled", f))
            self.assertEqual(dispatch.step(args), ("settled", f))
            self.assertEqual(cli.call_count, 1)
        with open_queue(self.path, self.cfg, create=False) as q:
            self.assertEqual(q.pending_cleanup(), [])
            self.assertEqual(q.restore().inflight, other)
            self.assertEqual(q.db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall(), before)

    def test_cleanup_refuses_uncommitted_or_inconsistent_journal_before_close(self):
        with open_queue(self.path, self.cfg) as q:
            _, f = q.next_action(self.prepared)
            never = lambda _: self.fail("cannot close an unconfirmed terminal operation")
            with self.assertRaisesRegex(ValueError, "terminal"):
                q.settle(f, query=never, close=never)
            first = self.accepted_query(f, "Published", True)
            q.reconcile(lambda _: first, lambda: 1, lambda *_: [])
            for bad in (self.accepted_query(f), self.accepted_query(f, "Aborted", True, True),
                        dict(first, captured_sequence_decimal="99"), dict(first, output_drained=False),
                        dict(first, command="mode4-close-repair-debt"), dict(first, source_released=True)):
                with self.subTest(receipt=bad), self.assertRaises(ValueError):
                    q.settle(f, query=lambda _: bad, close=never)
            for unavailable in (None, dict(first, revalidated=False), dict(first, failure={"code": 3})):
                self.assertEqual(q.settle(f, query=lambda _: unavailable, close=never), "unknown")
            self.assertEqual(q.settle(f, query=lambda _: first, close=lambda _: None), "pending")
            self.assertEqual(q.pending_cleanup(), [f])

    def test_previous_clock_epoch_can_only_clear_proven_terminal_debt(self):
        with open_queue(self.path, self.cfg) as q:
            _, f = q.next_action(self.prepared)
            q.reconcile(lambda _: self.accepted_query(f, "Published", True), lambda: 1, lambda *_: [])
            _, other = q.next_action(self.prepared)
            before = q.db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall()
        with patch("native_queue.Path.read_text", return_value="another-boot"):
            with self.assertRaisesRegex(ValueError, "clock epoch"), open_queue(self.path, self.cfg, create=False):
                self.fail("reopened previous scheduling epoch")
            with self.assertRaisesRegex(ValueError, "existing"), open_queue(self.path, self.cfg, cleanup_only=True):
                self.fail("created a queue in cleanup-only mode")
            with open_queue(self.path, self.cfg, create=False, cleanup_only=True) as q:
                def never(*_):
                    self.fail("unexpected dispatch, arrival or close action")
                for call in (lambda: q.next_action(never, never), lambda: q.reconcile(never, never, never),
                             lambda: q.begin_accepted_close(never, never),
                             lambda: q.supersede_unbound(never, never, never)):
                    with self.assertRaisesRegex(ValueError, "cleanup-only"):
                        call()
                self.assertEqual(q.pending_cleanup(), [f])
                with self.assertRaisesRegex(ValueError, "terminal"):
                    q.settle(other, query=never, close=never)
                complete = self.accepted_query(f, "Published", True, True)
                self.assertEqual(q.settle(f, query=lambda _: complete, close=never), "settled")
                self.assertEqual(q.pending_cleanup(), [])
                self.assertEqual(q.db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall(), before)

    def test_cleanup_of_old_aborted_action_preserves_original_failure(self):
        with open_queue(self.path, self.cfg) as q:
            _, f = q.next_action(self.prepared)
            aborted = self.accepted_query(f, "Aborted")
            q.reconcile(lambda _: aborted, lambda: 2, lambda *_: [])
            q.db.execute("DROP TABLE stripe_settlements")
        args = SimpleNamespace(file=f, database=self.path, registration=self.path.parent / "config")
        args.registration.write_text(encode(self.cfg))
        final = self.accepted_query(f, "Aborted", True, True)
        with patch.object(controller, "native", side_effect=[aborted, None, final]) as cli:
            self.assertEqual(controller.recover(args), "Aborted")
            self.assertEqual(controller.recover(args), "Aborted")
            self.assertEqual(cli.call_count, 3)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.pending_cleanup(), [])
            self.assertEqual(q.next_action(), ("aborted", f))

    def _reject_close(self, args, record, action):
        with patch.object(controller, "native", return_value=record) as cli, \
                patch.object(controller.RequestStream, "receipt_time") as clock, \
                patch.object(controller.RequestStream, "arrivals") as arrivals:
            with self.assertRaisesRegex(ValueError, "cleanup"):
                controller.recover(args)
            cli.assert_called_once_with(args, self.cfg["jobs"]["7"]["run_dir"], "mode4-query-repair")
            clock.assert_not_called()
            arrivals.assert_not_called()
        with open_queue(self.path, self.cfg, create=False) as q:
            self.assertEqual(q.next_action(), (action, 7))
            self.assertEqual(q.restore().boundary, 0)
            self.assertEqual(q.pending_cleanup(), [])

    def test_waiting_observations_cannot_start_cleanup(self):
        args = self._dispatcher()
        args.file, args.original, args.current = 7, None, self.path.parent / "current"
        args.current.write_text(encode(self.accepted_snapshots(7)[1]))
        with open_queue(self.path, self.cfg, create=False) as q:
            q.next_action(lambda i, job: (self.record(i, job), self.accepted_snapshots(i)[0]))
        for invalid in (self._query("Published", output_drained=False),
                        self._query("Planned", output_drained=True), self.accepted_query(7, "Planned", True)):
            with self.subTest(receipt=invalid):
                self._reject_close(args, invalid, "query")
        # A published repair may have outstanding source debt. Verify the result after a lost close reply.
        final = self._query("Published", source_released=True, all_cleanup_complete=True)
        with patch.object(controller, "native", side_effect=[self._query("Published"), None, final]) as cli:
            self.assertEqual(controller.recover(args), "Published")
            self.assertEqual([c.args[2] for c in cli.call_args_list],
                             ["mode4-query-repair", "mode4-close-repair-debt", "mode4-query-repair"])

    def test_durable_close_rechecks_the_phase_before_reissuing_cleanup(self):
        args = self._dispatcher()
        args.file = 7
        planned = self._query("Planned", output_closing=True, output_drained=True, journal_data_complete=True)
        with open_queue(self.path, self.cfg, create=False) as q:
            q.next_action(self.prepared)
            self.assertEqual(q.begin_accepted_close(lambda _: planned, lambda *_: self.accepted_snapshots(7)),
                             "close-debt")
        for invalid in (self._query("Published", output_drained=False), dict(planned, output_closing=False),
                        dict(planned, output_drained=False), self._query("Aborted"),
                        self._query("Published", journal_data_complete=False)):
            with self.subTest(receipt=invalid):
                self._reject_close(args, invalid, "query-close")
        final = self._query("Aborted", output_drained=True, source_released=True, all_cleanup_complete=True,
                            journal_data_complete=True)
        with patch.object(controller, "native", side_effect=[planned, None, final]) as cli:
            self.assertEqual(controller.recover(args), "Superseded")
            self.assertEqual(cli.call_count, 3)

    def test_replay_rejects_unreachable_planned_close_witness(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
            planned = dict(self.accepted_query(i, "Planned", True), output_closing=True)
            self.assertEqual(q.begin_accepted_close(lambda _: planned, lambda *_: self.accepted_snapshots(i)),
                             "close-debt")
            raw, = q.db.execute("SELECT witness FROM accepted_closures WHERE file=?", (i,)).fetchone()
            witness = json.loads(raw)
            witness[0]["output_closing"] = False
            with q.db:
                q.db.execute("UPDATE accepted_closures SET witness=? WHERE file=?", (encode(witness), i))
        with self.assertRaisesRegex(ValueError, "cleanup"), open_queue(self.path, self.cfg, create=False):
            self.fail("an unreachable close witness was replayed")

    def test_close_progress_is_monotone_across_queries_and_terminal_replay(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
            planned = dict(self.accepted_query(i), output_closing=True, journal_data_complete=True)
            q.begin_accepted_close(lambda _: planned, lambda *_: self.accepted_snapshots(i))
            with self.assertRaisesRegex(ValueError, "regressed"):
                q.reconcile(lambda _: dict(planned, output_closing=False), lambda: 1, lambda *_: [])
            final = dict(self.accepted_query(i, "Published", True, True), output_closing=False)
            # Old replies lacking journal_data_complete can still certify a legal publication.
            self.assertEqual(q.reconcile(lambda _: final, lambda: 2, lambda *_: []), "Published")
        with open_queue(self.path, self.cfg, create=False) as q:
            self.assertEqual(q.pending_cleanup(), [])
            with q.db:
                q.db.execute("UPDATE accepted_closures SET terminal=? WHERE file=?",
                             (encode(dict(final, journal_data_complete=False)), i))
        with self.assertRaisesRegex(ValueError, "regressed"), open_queue(self.path, self.cfg, create=False):
            self.fail("a regressed transfer receipt was replayed")

    def test_contradictory_terminal_flags_cannot_charge_time_or_consume_requests(self):
        with open_queue(self.path, self.cfg) as q:
            _, f = q.next_action(self.prepared)
            published = self.accepted_query(f, "Published", True)
            rows = q.db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall()

            def forbidden(*args):
                self.fail("contradictory progress cannot move the scheduler boundary")

            for invalid in (dict(published, output_closing=True),
                            dict(published, source_released=True),
                            dict(published, all_cleanup_complete=True),
                            dict(published, journal_data_complete=1),
                            dict(published, source_released=0),
                            dict(self.accepted_query(f, "Aborted", True, True), output_closing=True),
                            self.accepted_query(f, "Planned", True, True)):
                with self.subTest(receipt=invalid), self.assertRaisesRegex(ValueError, "cleanup"):
                    q.reconcile(lambda _: invalid, forbidden, forbidden)
                self.assertEqual(rows, q.db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall())
                self.assertEqual(q.restore().inflight, f)

            # Aborted can precede output drain. It is terminal for scheduling
            # while the source may still need to be closed.
            abort = dict(self.accepted_query(f, "Aborted", True), output_closing=True)
            self.assertEqual(q.reconcile(lambda _: abort, lambda: 17, lambda *_: []), "Aborted")
            self.assertEqual(q.pending_cleanup(), [f])
        with open_queue(self.path, self.cfg, create=False) as q:
            final = self.accepted_query(f, "Aborted", True, True)
            with self.assertRaisesRegex(ValueError, "cleanup"):
                q.settle(f, query=lambda _: dict(final, output_closing=True), close=forbidden)
            self.assertEqual(q.pending_cleanup(), [f])
            self.assertEqual(q.settle(f, query=lambda _: final, close=forbidden), "settled")
            self.assertEqual(q.pending_cleanup(), [])

    def test_closed_source_cannot_reopen_as_closing_during_ledger_replay(self):
        with open_queue(self.path, self.cfg) as q:
            _, f = q.next_action(self.prepared)
            terminal = dict(self.accepted_query(f, "Published", True, True), output_closing=False)
            self.assertEqual(q.reconcile(lambda _: terminal, lambda: 1, lambda *_: []), "Published")
            self.assertEqual(q.pending_cleanup(), [])
            with q.db:
                q.db.execute("UPDATE stripe_settlements SET terminal=? WHERE file=?",
                             (encode(dict(terminal, output_closing=True)), f))
        with self.assertRaisesRegex(ValueError, "cleanup"), open_queue(self.path, self.cfg, create=False):
            self.fail("a contradictory settlement was replayed")

    def test_terminal_receipt_is_atomic_and_rechecked_during_recovery(self):
        with open_queue(self.path, self.cfg) as q:
            _, f = q.next_action(self.prepared)
            terminal = self.accepted_query(f, "Published", True, True)
            q.db.execute("""CREATE TRIGGER interrupt BEFORE INSERT ON stripe_settlements
                BEGIN SELECT RAISE(ABORT, 'receipt unavailable'); END""")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "receipt unavailable"):
                q.reconcile(lambda _: terminal, lambda: 1, lambda *_: [])
            self.assertEqual(q.restore().inflight, f)
            q.db.execute("DROP TRIGGER interrupt")
            self.assertEqual(q.reconcile(lambda _: terminal, lambda: 2, lambda *_: []), "Published")
            self.assertEqual(q.pending_cleanup(), [])
            with q.db:
                q.db.execute("UPDATE stripe_settlements SET terminal=?",
                             (encode(dict(terminal, captured_epoch_decimal="2")),))
        with self.assertRaises(ValueError), open_queue(self.path, self.cfg, create=False):
            self.fail("accepted a settlement for another epoch")

    def test_invalid_full_export_cannot_be_bound_or_dispatched(self):
        cases = [
            (None, "birth", str(UUID(int=0))), (None, "range", None),
            (None, "range", "not-a-uuid"), (None, "shard_bytes", 0),
            (None, "shard_bytes", True), (None, "shard_bytes", "4096"),
            (None, "shard_bytes", (1 << 20) + 1),
            ("owner", "uid_decimal", "01000"), ("owner", "uid_decimal", str(1 << 32)),
            ("root", "visible_length_decimal", "00"), ("root", "visible_length_decimal", str(1 << 64)),
            ("root", "visible_length_decimal", str(7 * 10 * 4096)),
            ("row", "logical_length_decimal", "0"), ("row", "logical_length_decimal", "40961"),
            ("alloc", "allocation", str(UUID(int=0))), ("row", "allocations", None),
        ]
        with open_queue(self.path, self.cfg) as q:
            for section, key, value in cases:
                def malformed(i, job):
                    snap, _ = self.accepted_snapshots(i)
                    row = snap["revisions"][0]
                    target = {None: snap, "owner": snap["owner"], "root": snap["root"],
                              "row": row, "alloc": row["allocations"][0]}[section]
                    if value is None and key == "range":
                        del target[key]
                    else:
                        target[key] = value
                    return self.record(i, job), snap
                with self.subTest(section=section, key=key, value=value), self.assertRaises(ValueError):
                    q.next_action(malformed, malformed)
                self.assertEqual(q.next_action(), ("unbound", 7))
                self.assertEqual(q.db.execute("SELECT COUNT(*) FROM stripe_inputs").fetchone(), (0,))
            def incomplete_native(i, job):
                snap, _ = self.accepted_snapshots(i)
                snap["metadata_observation_only"] = True
                del snap["revisions"][0]["allocations"]
                return self.record(i, job), snap
            with self.assertRaises(ValueError):
                q.next_action(recover_prepared=incomplete_native)
            self.assertEqual(q.next_action(recover_prepared=lambda i, job:
                             (self.record(i, job), self.accepted_snapshots(i)[0])), ("dispatch", 7))

    def test_invalid_historical_full_export_cannot_be_replaced_by_an_archive(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(lambda i, job: (self.record(i, job), self.accepted_snapshots(i)[0]))
            raw, = q.db.execute("SELECT binding FROM stripe_inputs WHERE file=?", (i,)).fetchone()
            entry = json.loads(raw)
            entry["source_snapshot"]["range"] = str(UUID(int=0))
            with q.db:
                q.db.execute("UPDATE stripe_inputs SET binding=? WHERE file=?", (json.dumps(entry), i))
            actions = q.db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall()

            def unexpected(*_):
                self.fail("a damaged snapshot must not authorize a query, replacement or close")

            for attempt in (q.restore, q.next_action, lambda: q.begin_accepted_close(unexpected, unexpected)):
                with self.assertRaisesRegex(ValueError, "nonzero canonical UUID"):
                    attempt()
            self.assertEqual(q.db.execute("SELECT COUNT(*) FROM accepted_closures").fetchone(), (0,))
        with self.assertRaisesRegex(ValueError, "nonzero canonical UUID"):
            with open_queue(self.path, self.cfg, create=False):
                self.fail("reopened an invalid historical export")
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall(), actions)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM accepted_closures").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT binding FROM stripe_inputs WHERE file=?", (i,)).fetchone(),
                             (json.dumps(entry),))
            # Restore only the original bytes in this fixture, then check the reserved action.
            db.execute("UPDATE stripe_inputs SET binding=? WHERE file=?", (raw, i))
        db.close()
        with open_queue(self.path, self.cfg, create=False) as q:
            self.assertEqual(q.next_action(), ("query", i))
            self.assertEqual(q.db.execute("SELECT * FROM actions ORDER BY ordinal").fetchall(), actions)

    def test_reopen_uses_original_allocations_saved_at_binding(self):
        def prepare(i, job):
            old, _ = self.accepted_snapshots(i)
            old["slots"].append(dict(stripe_decimal="999", kind="hole"))
            old["revisions"].append(dict(stripe_decimal="1000"))
            return self.record(i, job), old
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(prepare)
        with open_queue(self.path, self.cfg) as q:
            old, new = self.accepted_snapshots(i)
            query = lambda _: self.accepted_query(i)
            altered = deepcopy(old)
            altered["revisions"][0]["allocations"][0]["allocation"] = str(UUID(int=970))
            with self.assertRaisesRegex(ValueError, "differs from the one bound"):
                q.begin_accepted_close(query, lambda *_: (altered, new))
            self.assertEqual(q.next_action(), ("query", i))
            self.assertEqual(q.begin_accepted_close(query, lambda *_: (None, new)), "close-debt")
            raw, = q.db.execute("SELECT witness FROM accepted_closures WHERE file=?", (i,)).fetchone()
            source = json.loads(raw)[1]
            self.assertEqual(source["slots"], old["slots"])
            self.assertEqual(source["revisions"], old["revisions"])
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("query-close", i))

    def test_restart_checks_bound_source_against_persisted_close_intent(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(lambda i, job: (self.record(i, job), self.accepted_snapshots(i)[0]))
            new = self.accepted_snapshots(i)[1]
            self.assertEqual(q.begin_accepted_close(lambda _: self.accepted_query(i), lambda *_: (None, new)),
                             "close-debt")
            # This allocation still has the right file, shard, and generation,
            # and the proof is internally consistent. The binding names a different allocation.
            raw, = q.db.execute("SELECT witness FROM accepted_closures WHERE file=?", (i,)).fetchone()
            witness = json.loads(raw)
            witness[1]["revisions"][0]["allocations"][0]["allocation"] = str(UUID(int=973))
            with q.db:
                q.db.execute("UPDATE accepted_closures SET witness=? WHERE file=?", (json.dumps(witness), i))
        with self.assertRaisesRegex(ValueError, "invalid durable close intent"), open_queue(self.path, self.cfg):
            pass

    def test_legacy_registration_without_archived_source_stays_in_flight(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
            query = lambda _: self.accepted_query(i)
            old, new = self.accepted_snapshots(i)
            self.assertEqual(q.begin_accepted_close(query, lambda *_: (None, new)), "unknown")
            self.assertEqual(q.next_action(), ("query", i))
            self.assertEqual(q.begin_accepted_close(query, lambda *_: (old, new)), "close-debt")

    def test_accepted_replacement_restarts_after_each_cleanup_phase(self):
        empty = lambda *_: []
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
            query = lambda _: self.accepted_query(i)
            self.assertEqual(q.reconcile(query, lambda: 1, empty), "Planned")
            self.assertEqual(q.begin_accepted_close(query, lambda *_: self.accepted_snapshots(i)), "close-debt")
        for receipt, status in ((None, "unknown"), (self.receipt(i, "Missing"), "unknown"),
                                (self.accepted_query(i), "close-debt"), (self.accepted_query(i, "Aborted"), "close-debt"),
                                (self.accepted_query(i, "Aborted", True), "close-debt")):
            with open_queue(self.path, self.cfg) as q:
                self.assertEqual(q.next_action(), ("query-close", i))
                self.assertEqual(q.reconcile(lambda _: receipt, lambda: 1, empty), status)
                self.assertIsNone(q.db.execute("SELECT outcome FROM actions").fetchone()[0])
        terminal = self.accepted_query(i, "Aborted", True, True)
        with open_queue(self.path, self.cfg) as q:
            with q.db:
                q.db.execute("""CREATE TRIGGER deny_terminal BEFORE UPDATE OF terminal ON accepted_closures
                    BEGIN SELECT RAISE(ABORT, 'simulated database failure'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                q.reconcile(lambda _: terminal, lambda: 5, lambda *_: [(3, [i])])
            self.assertIsNone(q.db.execute("SELECT outcome FROM actions").fetchone()[0])
            q.db.execute("DROP TRIGGER deny_terminal")
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.reconcile(lambda _: terminal, lambda: 5, lambda *_: [(3, [i])]), "Superseded")
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.restore().superseded, [i])
            self.assertEqual(q.restore().completed, [])
            self.assertEqual(q.restore().observations, 1)
            self.assertNotEqual(q.next_action(self.prepared)[1], i)

    def test_publication_wins_after_accepted_close_decision(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
            q.begin_accepted_close(lambda _: self.accepted_query(i), lambda *_: self.accepted_snapshots(i))
            receipt = self.accepted_query(i, "Published", True)
            self.assertEqual(q.reconcile(lambda _: receipt, lambda: 2, lambda *_: []), "close-debt")
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("query-close", i))
            receipt = self.accepted_query(i, "Published", True, True)
            self.assertEqual(q.reconcile(lambda _: receipt, lambda: 3, lambda *_: []), "Published")
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.restore().completed, [i])
            self.assertEqual(q.restore().superseded, [])

    def test_close_requires_independent_target_revision_and_original_identity(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
            old, changed = self.accepted_snapshots(i)
            planned = self.accepted_query(i)
            begin = lambda query, a, b: q.begin_accepted_close(lambda _: query, lambda *_: (a, b))
            neighbour = deepcopy(changed)
            neighbour["slots"], neighbour["revisions"] = old["slots"], old["revisions"]
            self.assertEqual(begin(planned, old, neighbour), "unchanged")
            for query in (None, dict(planned, failure={"code": 66}), self.receipt(i, "Missing")):
                self.assertEqual(begin(query, old, changed), "unknown")
            for key in ("operation", "child", "plan", "source_pin", "captured_root", "session", "stripe_decimal"):
                with self.assertRaises(ValueError):
                    begin(dict(planned, **{key: str(UUID(int=1000))}), old, changed)
            for section, key, value in (("root", "visible_length_decimal", "4096"), ("root", "epoch_decimal", "2"),
                                        ("root", "sequence_decimal", "0"), ("journal", "snapshot_state", "released"),
                                        ("object", "incarnation", "other"), ("owner", "client_namespace", "other")):
                invalid = deepcopy(changed)
                invalid[section][key] = value
                with self.assertRaises(ValueError):
                    begin(planned, old, invalid)
            for invalid in (dict(changed, range=old["range"]), dict(changed, birth=str(UUID(int=1001)))):
                with self.assertRaises(ValueError):
                    begin(planned, old, invalid)
            invalid = deepcopy(changed)
            invalid["revisions"][0]["allocations"][0]["allocation"] = old["revisions"][0]["allocations"][0]["allocation"]
            with self.assertRaises(ValueError):
                begin(planned, old, invalid)
            with self.assertRaises(OSError):
                q.begin_accepted_close(lambda _: planned, lambda *_: (_ for _ in ()).throw(OSError("export failed")))
            self.assertEqual(q.next_action(), ("query", i))
            self.assertEqual(begin(planned, old, changed), "close-debt")
            for result in (dict(self.accepted_query(i, "Aborted", True, True), source_pin=str(UUID(int=1010))),
                           dict(self.accepted_query(i, "Aborted"), all_cleanup_complete=True)):
                with self.assertRaises(ValueError):
                    q.reconcile(lambda _: result, lambda: 3, lambda *_: [])
            self.assertEqual(q.next_action(), ("query-close", i))

    def test_old_stripe_database_keeps_abort_semantics_without_witness(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
            q.db.execute("DROP TABLE accepted_closures")
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("query", i))
            self.assertEqual(q.reconcile(lambda _: self.accepted_query(i, "Aborted", True, True), lambda: 1,
                                         lambda *_: []), "Aborted")
            self.assertEqual(q.next_action(), ("aborted", i))

    def test_adaptive_controller_recovers_superseded_task(self):
        self.enable_adaptive()
        self._recover_interrupted_close()

    def test_controller_recovers_after_close_reply_and_followup_query_are_lost(self):
        self._recover_interrupted_close()

    def _recover_interrupted_close(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
        inputs = dict(registration=self.cfg, arrivals=[], file_cli="unused", client_config="unused")
        inputs["original"], inputs["current"] = self.accepted_snapshots(i)
        args = SimpleNamespace(database=self.path, file=i)
        for key, data in inputs.items():
            path = self.path.parent / key
            path.write_text(json.dumps(data))
            setattr(args, key, path)
        planned, terminal = self.accepted_query(i), self.accepted_query(i, "Aborted", True, True)
        with patch.object(controller, "native", side_effect=[planned, planned, None, None]) as cli:
            self.assertEqual(controller.recover(args), "unknown")
            self.assertEqual([call.args[2] for call in cli.call_args_list],
                             ["mode4-query-repair", "mode4-query-repair", "mode4-close-repair-debt", "mode4-query-repair"])
            self.assertEqual({call.args[1] for call in cli.call_args_list}, {self.cfg["jobs"][str(i)]["run_dir"]})
        args.original = args.current = None
        with patch.object(controller, "native", side_effect=[terminal]) as cli:
            self.assertEqual(controller.recover(args), "Superseded")
            self.assertEqual(controller.recover(args), "Superseded")
            self.assertEqual(cli.call_count, 1)

    def test_retirement_requires_a_matched_newer_source_and_no_grant(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(lambda *_: None)
            clock = lambda: 5
            empty = lambda *_: []
            for evidence in (self.prepared(i, self.cfg["jobs"][str(i)]), self.newer((i+1) % 8),
                             self.newer(i, state="Published"), self.newer(i, state="Planned"),
                             self.newer(i, revision="1"), self.newer(i, generation="0"),
                             self.newer(i, generation="1"), self.newer(i, revision="00080"),
                             self.newer(i, content="z")):
                with self.assertRaises(ValueError):
                    q.supersede_unbound(lambda *_: evidence, clock, empty)
            receipt, snap = self.newer(i)
            for key, value in (("failure", {}), ("published", True), ("revalidated", False), ("schema", True)):
                with self.assertRaises(ValueError):
                    q.supersede_unbound(lambda *_: (dict(receipt, **{key: value}), snap), clock, empty)
            for altered in (dict(snap, slots=[]), dict(snap, slots=snap["slots"]*2),
                            dict(snap, revisions=snap["revisions"]*2), dict(snap, root={}), dict(snap, session="old")):
                with self.assertRaises(ValueError):
                    q.supersede_unbound(lambda *_: (receipt, altered), clock, empty)
            self.assertEqual(q.supersede_unbound(lambda *_: None, clock, empty), "unknown")
            with self.assertRaises(ValueError):
                q.supersede_unbound(lambda *_: (receipt, snap), clock, lambda a,b: [(b, [])])
            self.assertEqual(q.next_action(), ("unbound", i))
            self.assertEqual(q.restore().superseded, [])
            self.assertEqual(q.next_action(recover_prepared=self.prepared), ("dispatch", i))
            with self.assertRaises(ValueError):
                q.supersede_unbound(lambda *_: (receipt, snap), clock, empty)
            self.assertEqual(q.next_action(), ("query", i))

    def test_new_generation_and_same_generation_relocation_both_retire_only_old_work(self):
        retired, published = [], []
        for ordinal in range(8):
            with open_queue(self.path, self.cfg) as q:
                self.assertEqual(q.restore().superseded, retired)
                self.assertEqual(q.restore().completed, published)
                clock = lambda: ordinal+1
                if ordinal < 2:
                    _, i = q.next_action(lambda *_: None)
                    # Rewriting identical bytes can advance both counters. A repair
                    # preserves generation and bytes while advancing the revision.
                    proof = self.newer(i, generation=str(2-ordinal), content="a")
                    self.assertEqual(q.supersede_unbound(lambda *_: proof, clock, lambda *_: [(ordinal, [])]),
                                     "Superseded")
                    with self.assertRaises(ValueError):
                        q.supersede_unbound(lambda *_: proof, clock, lambda *_: [])
                    retired.append(i)
                else:
                    _, i = q.next_action(self.prepared)
                    self.assertNotIn(i, retired)
                    q.reconcile(lambda _: self.receipt(i, "Published"), clock, lambda *_: [])
                    published.append(i)
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("finished-with-superseded", None))
            self.assertEqual((q.restore().completed, q.restore().superseded), (published, retired))
            self.assertEqual(q.restore().observations, 2)
            with q.db:
                q.db.execute("DELETE FROM supersessions WHERE file=?", (retired[0],))
            with self.assertRaises(ValueError):
                q.restore()

    def test_retired_ancestor_does_not_grant_readability_in_any_scenario(self):
        self.cfg.update(paths=[[]] + [list(range(i+1)) for i in range(8)],
                        scenarios=[0, 1], prior=[[list(range(8)), 1000]])
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(lambda *_: None), ("unbound", 0))
            q.supersede_unbound(lambda *_: self.newer(0), lambda: 1, lambda *_: [])
            action = q.restore().decide(1)
            self.assertEqual(action["order"], list(range(1, 8)))
            self.assertEqual((action["confirmed"], action["lower"], action["upper"]), (0, 0, 0))
            self.assertEqual(action["terms"], [])

    def test_late_preparation_cannot_revive_retired_reservation(self):
        with open_queue(self.path, self.cfg) as q:
            def delayed(i, job):
                prepared = self.prepared(i, job)
                q.supersede_unbound(lambda *_: self.newer(i), lambda: 1, lambda *_: [])
                return prepared
            with self.assertRaisesRegex(ValueError, "no longer unsubmitted"):
                q.next_action(delayed)
            self.assertEqual(q.restore().superseded, [7])
            self.assertIsNone(q.db.execute("SELECT operation FROM stripe_inputs").fetchone())
            for column in ("operation", "child"):
                with self.subTest(column=column):
                    q.db.execute(f"UPDATE actions SET {column}='unexpected'")
                    with self.assertRaisesRegex(ValueError, "invalid retirement"):
                        q.restore()
                    q.db.rollback()

    def test_binding_during_inspection_blocks_retirement(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(lambda *_: None)
            def delayed(file, _job):
                self.assertEqual(q.next_action(recover_prepared=self.prepared), ("dispatch", file))
                return self.newer(file)
            with self.assertRaisesRegex(ValueError, "no longer unsubmitted"):
                q.supersede_unbound(delayed, lambda: 1, lambda *_: [])
            self.assertEqual(q.next_action(), ("query", i))
            self.assertIsNone(q.db.execute("SELECT file FROM supersessions").fetchone())

    def test_evidence_write_failure_rolls_back_terminal_observation(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(lambda *_: None)
            q.db.execute("""CREATE TEMP TRIGGER stop_insert BEFORE INSERT ON supersessions
                BEGIN SELECT RAISE(ABORT, 'evidence write interrupted'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                q.supersede_unbound(lambda *_: self.newer(i), lambda: 2, lambda *_: [(1, [])])
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("unbound", i))
            self.assertEqual(q.restore().observations, 0)
            self.assertEqual(q.supersede_unbound(lambda *_: self.newer(i), lambda: 2, lambda *_: [(1, [])]),
                             "Superseded")
            self.assertEqual(q.restore().observations, 1)

    def test_delayed_observation_preserves_first_commit_and_its_arrivals(self):
        with open_queue(self.path, self.cfg) as q:
            _, i = q.next_action(self.prepared)
            def delayed(_run):
                q.reconcile(lambda _: self.receipt(i, "Published"), lambda: 2, lambda *_: [(1, [i])])
                q.next_action(self.prepared)
                return self.receipt(i, "Planned")
            with self.assertRaisesRegex(ValueError, "already resolved"):
                q.reconcile(delayed, lambda: 4, lambda *_: [])
            current = q.restore()
            self.assertEqual((current.completed, current.boundary, current.observations), ([i], 2, 1))
            self.assertIsNotNone(current.inflight)

    def test_reopen_requires_consistent_grant_before_and_after_publication(self):
        with open_queue(self.path, self.cfg) as q:
            _, file = q.next_action(self.prepared)
        for outcome in (None, "Published", "Aborted"):
            for mutation in ("DELETE FROM stripe_inputs", "UPDATE actions SET child=operation",
                             "UPDATE stripe_inputs SET operation='different'",
                             "UPDATE actions SET ordinal=5", "DELETE FROM settings"):
                with self.subTest(outcome=outcome, mutation=mutation):
                    damaged = self.path.with_name("damaged.sqlite")
                    with sqlite3.connect(self.path) as source, sqlite3.connect(damaged) as copy:
                        source.backup(copy)
                        if outcome is not None:
                            copy.execute("UPDATE actions SET outcome=?,observed_ns=1,arrivals='[]'", (outcome,))
                        copy.execute(mutation)
                    with self.assertRaises(ValueError), open_queue(damaged, self.cfg):
                        pass
        with open_queue(self.path, self.cfg) as q:
            self.assertEqual(q.next_action(), ("query", file))

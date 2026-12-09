from copy import deepcopy
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import UUID

from native_queue import open_queue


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
            expect = dict(cluster="example", client_namespace="ns", inode_decimal="88", incarnation="v", session="s",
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
                                 ("captured_root", str(UUID(int=0))), ("captured_epoch_decimal", "01"),
                                 ("captured_sequence_decimal", str(1 << 64)), ("source_pin", None)):
                def malformed(i, job):
                    return dict(self.record(i, job), **{field: value}), self.manifest(i)
                with self.subTest(field=field), self.assertRaises(ValueError):
                    q.next_action(malformed, malformed)
            self.assertEqual(q.next_action()[0], "unbound")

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

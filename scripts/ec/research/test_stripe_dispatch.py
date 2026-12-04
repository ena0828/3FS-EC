from copy import deepcopy
from pathlib import Path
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

from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import UUID

from native_queue import open_queue


class QueueTest(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.db = Path(area.name)/"control.sqlite"
        jobs = {}
        for i in range(4):
            identity = dict(cluster="test", client_namespace="client", inode_decimal=str(i+1),
                            incarnation="version", session="s", stripe_decimal="0",
                            replacement_mask_decimal="2049", source_order=[1,3,5,7,9,2,4,6,8,10],
                            strategy="pipeline", window=2, delivery="return")
            jobs[str(i)] = {"expect": identity, "run_dir": str(self.db.parent/str(i))}
        self.cfg = dict(boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(), start_ns=0,
                        jobs=jobs, reference=list(range(4)), scenarios=[1,8,0], prior=[[[0,1],2]],
                        repair_ns={"0":2,"1":3,"2":2,"3":3})

    def record(self, file, state="Published"):
        expect = self.cfg["jobs"][str(file)]["expect"]
        return dict(expect, schema=1, observed=True, revalidated=True, command="mode4-query-repair", state=state,
                    published=state=="Published", failure=None, operation=str(UUID(int=file+10)),
                    child=str(UUID(int=file+30)))

    def test_file_job_rejects_an_unreported_shared_layout(self):
        for job in self.cfg["jobs"].values():
            job["expect"].update(repair_layout="shared", strategy="helper", delivery="direct")
        with open_queue(self.db, self.cfg) as queue:
            _, selected = queue.next_action()
            actual = self.record(selected)
            legacy = dict(actual)
            del legacy["repair_layout"]
            with self.assertRaises(ValueError):
                queue.reconcile(lambda _: legacy, lambda: 1, lambda *_: [])
            self.assertEqual(queue.reconcile(lambda _: actual, lambda: 1, lambda *_: []), "Published")

    def test_registration_rejects_ambiguous_costs_and_duplicate_prior_rows(self):
        for key, value in (("prior", [[[0, 1], 2], [[0, 1], 0]]),
                           ("repair_ns", self.cfg["repair_ns"] | {"00": 99})):
            path = self.db.with_name(key + ".db")
            with self.subTest(key=key):
                with self.assertRaises(ValueError), open_queue(path, self.cfg | {key: value}):
                    pass
                self.assertFalse(path.exists())

    def test_restart_unknown_and_real_binding(self):
        with open_queue(self.db,self.cfg) as q:
            action, file = q.next_action()
            self.assertEqual(action,"dispatch")
            with self.assertRaises(BlockingIOError), open_queue(self.db,self.cfg):
                pass
        with open_queue(self.db,self.cfg) as q:
            self.assertEqual(q.next_action(),("query",file))
            original_run = self.cfg["jobs"][str(file)]["run_dir"]
            def get(run):
                self.assertEqual(run,original_run)
                return None
            clock = lambda: 10
            feed = lambda a,b: [(2,[]),(3,[0,1])]
            self.assertEqual(q.reconcile(get,clock,feed),"unknown")
            for change in ({"observed":False},{"revalidated":False},{"failure":{"code":7008}}):
                r = self.record(file) | change
                self.assertEqual(q.reconcile(lambda _:r,clock,feed),"unknown")
            partial = self.record(file)
            del partial["failure"]
            self.assertEqual(q.reconcile(lambda _:partial,clock,feed),"unknown")
            self.assertEqual(q.reconcile(lambda _:self.record(file,"Planned"),clock,feed),"Planned")
            for change in ({"inode_decimal":"999"},{"operation":str(UUID(int=999))},{"window":True},
                           {"command":"mode4-repair"},{"published":False},{"schema":True},{"schema":2}):
                r = self.record(file) | change
                with self.assertRaises(ValueError):
                    q.reconcile(lambda _:r,clock,feed)
            with self.assertRaises(ValueError):
                q.reconcile(lambda _:self.record(file),clock,lambda a,b: [(b,[])])
            self.assertEqual(q.reconcile(lambda _:self.record(file),clock,feed),"Published")
        with open_queue(self.db,self.cfg) as q:
            self.assertEqual(q.restore().completed,[file])
            self.assertEqual(q.restore().observations,2)
            with self.assertRaises(ValueError):
                q.reconcile(lambda _:self.record(file),lambda:11,lambda a,b:[])
            action, second = q.next_action()
            self.assertEqual(action,"dispatch")
            self.assertNotEqual(file,second)
            with self.assertRaises(ValueError):
                q.reconcile(lambda _:self.record(file),lambda:11,lambda a,b:[])
            self.assertEqual(q.reconcile(lambda _:self.record(second,"Aborted"),lambda:11,lambda a,b:[]),"Aborted")
        with open_queue(self.db,self.cfg) as q:
            self.assertEqual(q.next_action(),("aborted",second))
            self.assertEqual(q.restore().completed,[file])

    def test_restart_after_all_confirmations(self):
        for n in range(4):
            with open_queue(self.db,self.cfg) as q:
                action, file = q.next_action()
                self.assertEqual(action,"dispatch")
                self.assertEqual(q.reconcile(lambda _:self.record(file),lambda:n+1,lambda a,b:[]),"Published")
        with open_queue(self.db,self.cfg) as q:
            self.assertEqual(q.next_action(),("finished",None))
        for change in ({"start_ns":99},{"boot_id":"other"}):
            with self.assertRaises(ValueError), open_queue(self.db,self.cfg | change):
                pass

    def test_restart_validates_recorded_four_file_operation_and_child(self):
        operation, child = str(UUID(int=0xab)), str(UUID(int=0xcd))
        for state in ("Planned", "Published", "Aborted"):
            path = self.db.with_name(state + ".sqlite")
            with open_queue(path, self.cfg) as q:
                _, file = q.next_action()
                result = self.record(file, state) | {"operation": operation.upper(), "child": child.upper()}
                self.assertEqual(q.reconcile(lambda _: result, lambda: 1, lambda a, b: []), state)
            # Old writers normalize observed UUIDs before committing the row.
            with open_queue(path, self.cfg) as q:
                self.assertEqual(q.db.execute("SELECT operation,child FROM actions").fetchone(), (operation, child))
            invalid = [(None, child), (operation, None), ("invalid", child), (operation, operation),
                       (str(UUID(int=0)), child), (operation, str(UUID(int=0))), (operation.upper(), child)]
            if state != "Planned":
                invalid.append((None, None))
            with closing(sqlite3.connect(path)) as raw:
                for pair in invalid:
                    with self.subTest(state=state, pair=pair):
                        with raw:
                            raw.execute("UPDATE actions SET operation=?, child=?", pair)
                        with self.assertRaises(ValueError), open_queue(path, self.cfg):
                            pass

    def test_invalid_config_does_not_poison_new_queue(self):
        with self.assertRaises(ValueError), open_queue(self.db,self.cfg | {"repair_ns":{}}):
            pass
        with open_queue(self.db,self.cfg) as q:
            self.assertEqual(q.next_action()[0],"dispatch")

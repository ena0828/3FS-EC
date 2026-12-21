#!/usr/bin/env python3
"""Parser regressions from recorded r169 lifecycle and shutdown log grammar.

The golden cancel result sequence is from r169's 0-signal-cancel-lose.log;
the LeakSanitizer banner/113-byte report is also present in the independently
verified 0-signal-write_read-lose.log. Paths/addresses are normalized here.
No native process, database, compiler, or network is needed by these tests.
"""
import importlib.util
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("fdb_acceptance", Path(__file__).with_name("test-fdb-client.py"))
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)
LIBRARY = Path("/fixture/libfdb_c.so")
GOLDEN = """LOADED /fixture/libfdb_c.so
LIFECYCLE_BEGIN mode=cancel arm=lose api=710 cluster=/fixture/fdb.cluster prefix=fixture/
LIFECYCLE_RESULT phase=ready_before_action index=0 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_before_action index=1 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_before_action index=2 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_before_action index=3 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_before_action index=4 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_before_action index=5 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_before_action index=6 ready_before=0 rc=0 calls=1
LIFECYCLE_BATCH phase=ready_before_action success=7 cancelled=0 observed_not_ready=7
LIFECYCLE_RESULT phase=ready_after_action index=0 ready_before=1 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_after_action index=1 ready_before=1 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_after_action index=2 ready_before=1 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_after_action index=3 ready_before=1 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_after_action index=4 ready_before=1 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_after_action index=5 ready_before=1 rc=0 calls=1
LIFECYCLE_RESULT phase=ready_after_action index=6 ready_before=1 rc=0 calls=1
LIFECYCLE_BATCH phase=ready_after_action success=7 cancelled=0 observed_not_ready=0
LIFECYCLE_CANCELLED new_reads=7 commit=1 rc=1025
LIFECYCLE_RESULT phase=reset_resumed index=0 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=reset_resumed index=1 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=reset_resumed index=2 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=reset_resumed index=3 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=reset_resumed index=4 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=reset_resumed index=5 ready_before=0 rc=0 calls=1
LIFECYCLE_RESULT phase=reset_resumed index=6 ready_before=0 rc=0 calls=1
LIFECYCLE_BATCH phase=reset_resumed success=7 cancelled=0 observed_not_ready=7
LIFECYCLE_RESULT phase=submitted_then_action index=0 ready_before=0 rc=1025 calls=1
LIFECYCLE_RESULT phase=submitted_then_action index=1 ready_before=0 rc=1025 calls=1
LIFECYCLE_RESULT phase=submitted_then_action index=2 ready_before=0 rc=1025 calls=1
LIFECYCLE_RESULT phase=submitted_then_action index=3 ready_before=0 rc=1025 calls=1
LIFECYCLE_RESULT phase=submitted_then_action index=4 ready_before=0 rc=1025 calls=1
LIFECYCLE_RESULT phase=submitted_then_action index=5 ready_before=0 rc=1025 calls=1
LIFECYCLE_RESULT phase=submitted_then_action index=6 ready_before=0 rc=1025 calls=1
LIFECYCLE_BATCH phase=submitted_then_action success=0 cancelled=7 observed_not_ready=7
LIFECYCLE_TRANSACTION_WATCH action=cancel rc=1025
LIFECYCLE_DATA verified=1 cleaned=1
LIFECYCLE_STOP stop_rc=0 network_rc=0 joined=1
LIFECYCLE_CALLBACKS registered=40 exactly_once=40
LIFECYCLE_DONE mode=cancel arm=lose netRc=0 freed=0

=================================================================
==123==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 113 byte(s) in 1 object(s) allocated from:
    #0 0x4a7092 in malloc (/fixture/probe+0x4a7092)
    #1 0x4e5700 in edge_postjoin_113 /fixture/ClientLifecycle.cc:32:13

Objects leaked above:
0x60c000030040 (113 bytes)

SUMMARY: AddressSanitizer: 113 byte(s) leaked in 1 allocation(s).
"""


class LogAcceptanceTests(unittest.TestCase):
    def accepted(self, text=GOLDEN, arm="lose", rc=86):
        return RUNNER.validate_log(text, "cancel", arm, LIBRARY, rc)["pass"]

    def test_recorded_lsan_positive_control_is_accepted(self):
        self.assertTrue(self.accepted())

    def test_asan_positive_banner_is_also_accepted(self):
        self.assertTrue(self.accepted(GOLDEN.replace("ERROR: LeakSanitizer:", "ERROR: AddressSanitizer:")))

    def test_free_arm_requires_no_leaks(self):
        free = GOLDEN.split("\n=================================================================", 1)[0]
        free = free.replace("arm=lose", "arm=free").replace("netRc=0 freed=0", "netRc=0 freed=113")
        self.assertTrue(self.accepted(free, "free", 0))
        self.assertFalse(self.accepted(free, "lose", 0))

    def test_all_unexpected_sanitizer_errors_fail(self):
        for diagnostic in ("ERROR: AddressSanitizer: heap-use-after-free", "ERROR: LeakSanitizer: fatal error",
                           "runtime error: bad access", "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior",
                           "AddressSanitizer:DEADLYSIGNAL", "WARNING: found 1 unrecognized flag"):
            with self.subTest(diagnostic=diagnostic):
                self.assertFalse(self.accepted(GOLDEN + diagnostic + "\n"))

    def test_timeout_is_never_a_pass(self):
        self.assertFalse(self.accepted(rc="timeout"))

    def test_truncated_log_is_not_zero_leak_success(self):
        self.assertFalse(self.accepted(GOLDEN.split("LIFECYCLE_TRANSACTION_WATCH", 1)[0], rc="timeout"))

    def test_leak_identity_and_totals_are_exact(self):
        for before, after in (("edge_postjoin_113", "some_other_allocation"),
                              ("Direct leak of 113", "Direct leak of 114"),
                              ("in 1 object(s)", "in 2 object(s)"),
                              ("113 byte(s) leaked", "625 byte(s) leaked")):
            with self.subTest(before=before):
                self.assertFalse(self.accepted(GOLDEN.replace(before, after)))
        extra = "\nDirect leak of 512 byte(s) in 1 object(s) allocated from:\n    #0 unrelated\n"
        self.assertFalse(self.accepted(GOLDEN + extra))

    def test_loaded_library_and_marker_uniqueness(self):
        self.assertFalse(self.accepted(GOLDEN.replace("LOADED /fixture/", "LOADED /other/")))
        self.assertFalse(self.accepted(GOLDEN + "LOADED /fixture/libfdb_c.so\n"))
        self.assertFalse(self.accepted(GOLDEN + "LIFECYCLE_DATA verified=1 cleaned=1\n"))

    def test_wrong_watch_error_and_callbacks_fail(self):
        self.assertFalse(self.accepted(GOLDEN.replace("action=cancel rc=1025", "action=cancel rc=1101")))
        self.assertFalse(self.accepted(GOLDEN.replace("exactly_once=40", "exactly_once=39")))
        self.assertFalse(self.accepted(GOLDEN.replace("index=1 ready_before=0 rc=1025 calls=1",
                                                     "index=1 ready_before=0 rc=1025 calls=2")))

    def test_duplicate_or_missing_result_index_fails(self):
        self.assertFalse(self.accepted(GOLDEN.replace("submitted_then_action index=6", "submitted_then_action index=5")))
        removed = "LIFECYCLE_RESULT phase=reset_resumed index=6 ready_before=0 rc=0 calls=1\n"
        self.assertFalse(self.accepted(GOLDEN.replace(removed, "")))

    def test_ready_result_must_remain_successful(self):
        self.assertFalse(self.accepted(GOLDEN.replace("submitted_then_action index=0 ready_before=0",
                                                     "submitted_then_action index=0 ready_before=1")))

    def test_racing_call_may_succeed_without_becoming_a_failure(self):
        mixed = GOLDEN.replace("submitted_then_action index=0 ready_before=0 rc=1025",
                               "submitted_then_action index=0 ready_before=0 rc=0")
        mixed = mixed.replace("submitted_then_action success=0 cancelled=7", "submitted_then_action success=1 cancelled=6")
        self.assertTrue(self.accepted(mixed))


class DatabaseCapacityTests(unittest.TestCase):
    def capacity(self, total, free):
        root = Path("/fixture/missing/database")
        ancestor = Path("/fixture")
        with patch.object(Path, "exists", autospec=True, side_effect=lambda path: path == ancestor), \
             patch.object(Path, "is_dir", return_value=True), \
             patch.object(RUNNER.shutil, "disk_usage",
                          return_value=SimpleNamespace(total=total, used=total-free, free=free)) as usage:
            capacity = RUNNER.database_capacity(root)
        usage.assert_called_once_with(ancestor)
        return capacity

    def test_rejects_low_capacity_without_starting_a_server(self):
        gib = 1024 ** 3
        capacity = self.capacity(129 * gib, 5600 * 1024 ** 2)
        with self.assertRaisesRegex(ValueError, "Insufficient database filesystem capacity"):
            RUNNER.require_database_capacity(capacity)

    def test_accepts_capacity_above_server_limit_and_headroom(self):
        gib = 1024 ** 3
        capacity = self.capacity(8 * gib, 4 * gib)
        RUNNER.require_database_capacity(capacity)
        self.assertTrue(capacity["sufficient"])
        self.assertEqual(capacity["headroom_bytes"], 512 * 1024 ** 2)
        self.assertEqual(capacity["database_root"], str(Path("/fixture/missing/database")))

    def test_absolute_minimum_and_exact_boundary(self):
        mib = 1024 ** 2
        capacity = self.capacity(1024 * mib, 612 * mib)
        self.assertEqual(capacity["required_free_bytes"], 612 * mib)
        RUNNER.require_database_capacity(capacity)
        with self.assertRaises(ValueError):
            RUNNER.require_database_capacity(self.capacity(1024 * mib, 612 * mib - 1))


class DatabaseEvidenceTests(unittest.TestCase):
    def test_copies_diagnostics_but_not_data_pages_and_retains_originals(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root, output = parent / "database", parent / "output"
            (root / "trace").mkdir(parents=True)
            (root / "data").mkdir()
            output.mkdir()
            inputs = {"server.log": "server stopped\n", "server-receipt.json": "{}\n",
                      "fdb.cluster": "local:key@127.0.0.1:4500\n", "trace/events.xml": "<Event/>\n",
                      "data/storage.log": "not an evidence file\n", "data/page.sqlite": "database page\n"}
            for relative, contents in inputs.items():
                (root / relative).write_text(contents)
            receipt = RUNNER.preserve_database_evidence(root, output)
            expected = {name for name in inputs if not name.startswith("data/")}
            self.assertEqual(set(receipt["files"]), expected)
            self.assertFalse((output / "database-evidence/data").exists())
            for relative in expected:
                self.assertEqual((output / "database-evidence" / relative).read_bytes(), (root / relative).read_bytes())
            self.assertTrue((root / "data/page.sqlite").exists())

    def test_failure_diagnostics_are_preserved_without_a_success_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root, output = parent / "failed-database", parent / "output"
            root.mkdir()
            output.mkdir()
            (root / "configure.log").write_text("configuration failed\n")
            receipt = RUNNER.preserve_database_evidence(root, output)
            self.assertEqual(set(receipt["files"]), {"configure.log"})
            self.assertEqual((output / "database-evidence/configure.log").read_text(), "configuration failed\n")


if __name__ == "__main__":
    unittest.main()

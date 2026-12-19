#!/usr/bin/env python3
"""Receipt and budget checks only; no subprocess, service, or network calls."""
import contextlib
import ast
import copy
import fnmatch
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


regression = load("checked_regressions", "run-native-regressions.py")
budget = load("checked_system_budget", "system-job-budget.py")


class SystemEntrypoints(unittest.TestCase):
    def test_local_revision_is_explicit_and_never_falls_back_from_missing_hosted_identity(self):
        revision = "a" * 40
        self.assertEqual(regression.revision_binding(revision, None, {"GITHUB_SHA": revision}),
                         {"mode": "github-revision", "expected_revision": revision})
        for environment in ({}, {"GITHUB_SHA": "b" * 40}, {"GITHUB_SHA": revision[:12]}):
            with self.subTest(environment=environment), self.assertRaises(ValueError):
                regression.revision_binding(revision, None, environment)
        # An explicit local identity never claims that a hosted job verified it.
        self.assertEqual(regression.revision_binding(revision, revision, {"GITHUB_SHA": "b" * 40}),
                         {"mode": "local-revision", "expected_revision": revision})
        for expected in ("", revision[:12], "A" * 40, "b" * 40, True):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                regression.revision_binding(revision, expected, {})

    def test_local_build_requires_private_same_user_parent_and_unchanged_identity(self):
        build = Path("/private/build")
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1100)
        with mock.patch.object(type(build), "stat", return_value=info):
            regression.local_build_root(build, 1100, 1200, 1100, 1200)
            for identity in ((0, 0, 0, 0), (1101, 1200, 1100, 1200), (1100, 1201, 1100, 1200)):
                with self.subTest(identity=identity), self.assertRaises(ValueError):
                    regression.local_build_root(build, *identity)
            with self.assertRaises(ValueError):
                regression.local_build_root(build.with_name("elsewhere"), 1100, 1200, 1100, 1200)
            for mode, owner in ((stat.S_IFDIR | 0o750, 1100), (stat.S_IFDIR | 0o700, 1101),
                                (stat.S_IFREG | 0o700, 1100)):
                info.st_mode, info.st_uid = mode, owner
                with self.subTest(mode=mode, owner=owner), self.assertRaises(ValueError):
                    regression.local_build_root(build, 1100, 1200, 1100, 1200)

    def test_local_main_keeps_receipt_gates_and_original_driver_failure(self):
        source = Path(__file__).resolve().parents[3]
        core = load("local_regression_core", "run-core-tests.py")
        revision = "a" * 40
        with tempfile.TemporaryDirectory(prefix="local native admission ") as folder:
            root = Path(folder).resolve()
            build, work = root / "build", root / "regressions"
            (build / "tests").mkdir(parents=True)
            (root / "provenance").mkdir()
            cache = build / "CMakeCache.txt"
            cache.write_bytes(b"test fixture, never a compiled binary")
            binaries = {}
            for target in regression.TARGETS:
                path = build / "tests" / target
                path.write_bytes(target.encode())
                binaries[target] = regression.digest(path)
            built = {"schema": 1, "revision": revision, "source": str(source), "build": str(build),
                     "backend": "scalar", "isal": None, "ec_regression_targets_requested": True,
                     "targets": list(regression.TARGETS), "binaries": binaries,
                     "build_script_sha256": regression.digest(source / "scripts/ec/ci/build-native.sh"),
                     "cmake_cache_sha256": regression.digest(cache)}
            receipt = root / "provenance/native-build.json"
            def failed_driver(argv):
                output = Path(argv[argv.index("--output") + 1])
                output.mkdir()
                (output / "results.json").write_text(json.dumps({"status": "failed", "exitcode": 1}))
                return 1
            common = SimpleNamespace(main=mock.Mock(side_effect=failed_driver))
            def selected_module(path, name):
                return core if path.name == "run-core-tests.py" else common
            def command(argv, **kwargs):
                self.assertIn(argv[0], ("git", "ldd"))
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            argv = ["regressions", "--source", str(source), "--build", str(build), "--work", str(work),
                    "--backend", "scalar", "--local-revision", revision]
            with mock.patch.object(regression.sys, "argv", argv), \
                 mock.patch.object(regression.sys, "platform", "linux"), \
                 mock.patch.object(regression.os, "getuid", return_value=1100, create=True), \
                 mock.patch.object(regression.os, "geteuid", return_value=1100, create=True), \
                 mock.patch.object(regression.os, "getgid", return_value=1200, create=True), \
                 mock.patch.object(regression.os, "getegid", return_value=1200, create=True), \
                 mock.patch.object(regression.os, "umask"), \
                 mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch.object(regression, "module", side_effect=selected_module), \
                 mock.patch.object(regression, "local_build_root") as private, \
                 mock.patch.object(regression.subprocess, "check_output", return_value=revision + "\n"), \
                 mock.patch.object(regression.subprocess, "run", side_effect=command), \
                 contextlib.redirect_stdout(io.StringIO()):
                for mutation in ("revision", "binary", "cache", "build-script"):
                    changed = copy.deepcopy(built)
                    if mutation == "revision":
                        changed["revision"] = "b" * 40
                    elif mutation == "binary":
                        changed["binaries"][regression.TARGETS[0]] = "0" * 64
                    elif mutation == "cache":
                        changed["cmake_cache_sha256"] = "0" * 64
                    else:
                        changed["build_script_sha256"] = "0" * 64
                    receipt.write_text(json.dumps(changed))
                    with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                        regression.main()
                    self.assertFalse(work.exists())
                    common.main.assert_not_called()
                receipt.write_text(json.dumps(built))
                self.assertEqual(regression.main(), 1)
                private.assert_called_with(build, 1100, 1200, 1100, 1200)
                original = (work / "result.json").read_bytes()
                generation = root / "regressions-g000002-abcdef"
                argv[argv.index("--work") + 1] = str(generation)
                self.assertEqual(regression.main(), 1)
                self.assertEqual((work / "result.json").read_bytes(), original)
                with self.assertRaises(ValueError): regression.main()
                self.assertEqual(common.main.call_count, 2)
            self.assertEqual(common.main.call_args_list, [mock.call([
                "--bin-dir", str(build / "tests"), "--tmp-root", str(directory / "tmp"),
                "--output", str(directory / "tests"), "--suite", "all", "--include-legacy", "--timeout", "300"])
                for directory in (work, generation)])
            report = json.loads((work / "result.json").read_text())
            self.assertEqual(report["revision_binding"], {"mode": "local-revision", "expected_revision": revision})
            self.assertEqual(report["driver_exitcode"], 1)
            self.assertEqual(report["status"], "incomplete")
            self.assertNotIn("passed", report)
            self.assertEqual(report["native_build_sha256"], regression.digest(receipt))
            for kind, required in (("storage", regression.MANDATORY), ("service", regression.SERVICE_MANDATORY),
                                   ("client", regression.CLIENT_MANDATORY)):
                self.assertEqual(report[f"required_{kind}_cases"], sorted(required))
            for path in ("storage/store/TestEcGcExecutor.cc", "storage/store/EcGcAbsentExecutorTests.inc",
                         "storage/store/TestEcEmptyGroupTrim.inc", "storage/store/TestEcHelperDirectAuthorization.cc",
                         "storage/store/TestEcStagingBridge.cc", "client/TestEcRepairPipeline.cc",
                         "client/TestEcHealthyCopy.cc", "client/TestEcStripeClient.cc",
                         "storage/service/EcHelperStampNativeTests.inc", "storage/service/EcHelperDirectNativeTests.inc",
                         "storage/service/TestEcGcDiscoveryService.cc", "client/TestEcTreeRepairJournal.cc",
                         "client/TestEcTreeReadClient.cc"):
                fixture = source / "tests" / path
                self.assertEqual(report["inputs_sha256"][str(fixture)], regression.digest(fixture))
            for path in ("common/net/IOWorker.cc", "common/net/TransportPool.cc", "common/net/TransportPool.h",
                         "client/ec/detail/EcQuorumRead.h", "client/storage/EcRequestControl.h",
                         "client/storage/EcQueuedSend.h", "client/storage/StorageClientImpl.cc"):
                implementation = source / "src" / path
                self.assertEqual(report["inputs_sha256"][str(implementation)], regression.digest(implementation))
            for path in ("ec_stage/EcStagingEngine.cc", "ec_codec/EcContribution.h", "ec_repair/EcRepairPlan.cc",
                         "ec_rmw/NativeEcRmwIo.h", "ec_rmw/NativeEcRmwIo.cc",
                         "service/StorageOperator.h", "service/EcRmwOperator.cc",
                         "ec_helper/EcHelperProofActivation.h", "ec_helper/EcHelperForward.h",
                         "service/EcHelperOperator.cc", "service/EcHelperDirectOperator.cc",
                         "ec_repair/EcHelperDirectAuthorization.h"):
                implementation = source / "src/storage" / path
                self.assertEqual(report["inputs_sha256"][str(implementation)], regression.digest(implementation))
            for path in ("detail/EcStripeClientCore.h", "detail/EcPinnedReadRange.h", "EcStripeClientCore.cc",
                         "detail/EcHealthyCopy.h", "EcRepairPipeline.cc", "EcStripeClientMutation.cc", "EcFileRepairClient.cc",
                         "EcStripeClientRead.cc", "EcFileClientTreeRead.cc"):
                implementation = source / "src/client/ec" / path
                self.assertEqual(report["inputs_sha256"][str(implementation)], regression.digest(implementation))

    def test_regression_generation_is_fresh_canonical_and_bound_to_build_parent(self):
        with tempfile.TemporaryDirectory() as folder:
            parent = Path(folder).resolve()
            build = parent / "build"
            build.mkdir()
            for name in ("regressions", "regressions-g000001", "regressions-" + "a" * 64):
                regression.regression_work_root(parent / name, build)
            for path in (parent / "arbitrary", parent / "regressions-", parent / "regressions-../escape",
                         parent / "regressions-A", parent / ("regressions-" + "a" * 65),
                         build / "regressions-g000001", Path("regressions-g000001"),
                         parent / "missing" / ".." / "regressions-g000001"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    regression.regression_work_root(path, build)
            old = parent / "regressions-g000001"
            old.mkdir(); (old / "storage.xml").write_bytes(b"original XML evidence")
            with self.assertRaises(ValueError): regression.regression_work_root(old, build)
            self.assertEqual((old / "storage.xml").read_bytes(), b"original XML evidence")
            file = parent / "regressions-file"
            file.write_bytes(b"not a fresh directory")
            with self.assertRaises(ValueError): regression.regression_work_root(file, build)
            # lexists, unlike exists, also rejects a dangling symlink.
            candidate = parent / "regressions-dangling"
            with mock.patch.object(regression.os.path, "lexists", return_value=True):
                with self.assertRaises(ValueError): regression.regression_work_root(candidate, build)
            with mock.patch.object(type(candidate), "resolve", return_value=parent / "elsewhere"):
                with self.assertRaises(ValueError): regression.regression_work_root(candidate, build)

    def test_required_target_retirement_cases_are_selected_by_real_driver(self):
        driver = regression.module(Path(__file__).parent.parent / "test-native-fragments.py", "retirement_native_driver")
        filters = {"storage": driver.STORAGE_FILTER + ":" + driver.LEGACY_FILTER,
                   "service": driver.SERVICE_FILTER, "client": driver.CLIENT_FILTER}
        self.assertTrue(all(regression.TARGET_RETIREMENT_REQUIRED.values()))
        required = {**regression.TARGET_RETIREMENT_REQUIRED, "client": regression.CLIENT_MANDATORY}
        required["service"] = required["service"] | regression.SERVICE_MANDATORY
        required["storage"] = required["storage"] | regression.MANDATORY
        for kind, names in required.items():
            for name in names:
                with self.subTest(suite=kind, case=name):
                    self.assertTrue(any(fnmatch.fnmatchcase(name, pattern) for pattern in filters[kind].split(":")))

    def test_native_filters_cover_ec_cases_in_sources_and_includes(self):
        root = Path(__file__).resolve().parents[3]
        driver = regression.module(root / "scripts/ec/test-native-fragments.py", "inventory_native_driver")
        service = (root / "tests/storage/service/TestEcStageService.cc").read_text(encoding="utf-8")
        for fixture in ("EcHelperStampNativeTests.inc", "EcHelperDirectNativeTests.inc"):
            self.assertIn(f'#include "{fixture}"', service)
        # Filtered --gtest_list_tests alone cannot detect a missing fixture.
        declaration = re.compile(r"^\s*TEST(?:_F)?\(\s*(TestEc[A-Z]\w*|EcHealthyCopy)\s*,\s*(\w+)\s*\)", re.M)
        # Count the declarations independently of the receipt's required names.
        # The range and padding checks include both previously selected controls.
        required = {
            "client": (regression.CLIENT_MANDATORY, 63, (
                "TestEcRepairPipeline.HelperReturnDistinguishesOrderedHandoff",
                "EcHealthyCopy.UnconfirmedWrites", "TestEcStripeClient.JoinedFragmentErrorsMove",
                "TestEcRepairPipeline.BlockFirstPreservesUnconfirmed", "TestEcRepairPipeline.ReadExceptionsWake",
                "TestEcBlockRead.ConcurrentClose",
                "TestEcRepairPipeline.WriteFirst",
                "TestEcRepairPipeline.VerifiedPrefix", "TestEcTreeReadClient.ReadAndReleasePersist",
                "TestEcTreeReadClient.UnchangedPhase", "TestEcTreeReadClient.PrivateDelivery",
                "TestEcNativeTransportPolicy.PendingIntentResumes", "TestEcNativeTransportPolicy.ClientResumeUses",
                "TestEcRepairPipeline.ClientSuffix", "TestEcRepairPipeline.BlockFirstAdmissionIsRelative",
                "TestEcFlatReadClient.",
                "TestEcBlockRead.Verified", "TestEcTreeReadClient.VerifiedPadding",
                "TestEcTreeReadClient.RangeQuorum", "TestEcTreeReadClient.LargeRangeFallback",
                "TestEcTreeRepairJournal.FailedInitialWrite", "TestEcTreeRepairJournal.NeverReplaces",
                "TestEcTreeRepairJournal.UnpublishedDirectory", "TestEcTreeRepairJournal.OnlyCanonical")),
            "storage/store": (regression.MANDATORY, 13, (
                "TestEcHelperDirectAuthorization.OptionalDelegationSlots",
                "TestEcStagingBridge.InconsistentWholeCrc", "TestEcStagingBridge.SealRechecksEveryBlock",
                "TestEcRmw.ReconstructedDataMustMatch", "TestEcRmw.CrossRowPatch",
                "TestEcRmw.SparseVisibleSuffix", "TestEcRmw.FullOverwriteStillRejects",
                "TestEcAuthorizationV2.OwnedStageRechecks",
                "TestEcGcExecutor.AdjacentSecond", "TestEcGcExecutor.ClosingDuringAdjacentSecond",
                "TestEcGcAbsentExecutor.AdjacentSecond", "TestEcRmw.CompletionNotification")),
            "storage/service": (regression.SERVICE_MANDATORY, 55, (
                "TestEcAuthorizedService.LegacyDurableReceipts",
                "TestEcDefaultRepairClock.AppendGrantAtWorker",
                "TestEcDefaultRepairClock.DirectEmptyBegin", "TestEcDefaultRepairClock.DirectPeerSeal",
                "TestEcSendQueue.", "TestEcHelperDeadline.Queued",
                "TestEcNativeRepairService.DirectRejectsMalformedRetries",
                "TestEcNativeRepairService.ClockedReturnFinalHandoff",
                "TestEcNativeRepairService.ClockedDirectFinalHandoff",
                "TestEcNativeRepairService.LegacyReturnFinalHandoff",
                "TestEcNativeRepairService.LegacyDirectFinalHandoff",
                "TestEcNativeRepairService.PrefixProbeDeferral",
                "TestEcResumeInteraction.",
                "TestEcNativeRepairService.BothHelperProtocolsHonor",
                "TestEcNativeRepairService.PinnedRepairSkipsParity",
                "TestEcStageService.AdmissionUsesOne", "TestEcStageService.ReplacingBorrowedGrant",
                "TestEcNativeRepairFullWindow.BlockFirstReusesReconciledPrefix",
                "TestEcNativeRepairService.HelperReadsRespectDeadline", "TestEcRmwNative.ReceivingRenewal",
                "TestEcRmwNative.WorkerLifetimeCrossed", "TestEcRmwNative.LostSealReplyReopens",
                "TestEcRmwNative.ChecksEveryRequiredRight", "TestEcHelperClockSamples.FinalHandoffSamples",
                "TestEcGcDiscoveryService.AdjacentSeconds", "TestEcGcDiscoveryService.NeitherFrozen",
                "TestEcGcAbsentDiscoveryService.AdjacentSeconds", "TestEcNativeRepairService.DirectSameBlock",
                "TestEcHelperClockSamples.ActivationDelay", "TestEcHelperClockSamples.ShortProofBudget",
                "TestEcHelperClockSamples.ProofClockRollback", "TestEcDefaultRepairClock.DirectResume")),
        }
        for folder, selection in (("client", driver.CLIENT_FILTER),
                                  ("storage/store", driver.STORAGE_FILTER),
                                  ("storage/service", driver.SERVICE_FILTER)):
            cases = set()
            for path in (root / "tests" / folder).rglob("*"):
                if path.suffix not in {".cc", ".inc"}:
                    continue
                for suite, case in declaration.findall(path.read_text(encoding="utf-8")):
                    name = f"{suite}.{case}"
                    self.assertNotIn(name, cases, path)
                    cases.add(name)
            self.assertTrue(cases, folder)
            missed = sorted(name for name in cases if not any(
                fnmatch.fnmatchcase(name, part) for part in selection.split(":")))
            self.assertEqual(missed, [], folder)
            mandatory, count, prefixes = required[folder]
            selected = {name for name in cases if name.startswith(prefixes)}
            self.assertEqual(len(selected), count, folder)
            self.assertLessEqual(selected, mandatory, folder)

    def test_other_green_cases_do_not_satisfy_target_retirement_acceptance(self):
        required = {"storage": {"Retirement.DurableAndHeldTicket"},
                    "service": {"Retirement.RealRpcAndDisabled"}}
        def case(name):
            return {"name": name, "executed": True, "failed": False, "skipped": False}
        rows = [{"suite": kind, "xml_results": {"cases": [case("Unrelated.Passed"), case(name)]}}
                for kind, names in required.items() for name in names]
        with mock.patch.object(regression, "TARGET_RETIREMENT_REQUIRED", required):
            self.assertEqual(regression.check_target_retirement({"suites": rows}),
                             {kind: sorted(names) for kind, names in required.items()})
            for mutation in ("missing", "duplicate_suite", "wrong_suite", "duplicate_case",
                             "not_executed", "failed", "skipped"):
                changed = copy.deepcopy(rows)
                if mutation == "missing":
                    changed[0]["xml_results"]["cases"].pop()
                elif mutation == "duplicate_suite":
                    changed.append(copy.deepcopy(changed[0]))
                elif mutation == "wrong_suite":
                    changed[0]["xml_results"], changed[1]["xml_results"] = (
                        changed[1]["xml_results"], changed[0]["xml_results"])
                elif mutation == "duplicate_case":
                    changed[0]["xml_results"]["cases"].append(copy.deepcopy(changed[0]["xml_results"]["cases"][-1]))
                else:
                    changed[0]["xml_results"]["cases"][-1][
                        "executed" if mutation == "not_executed" else mutation] = mutation != "not_executed"
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    regression.check_target_retirement({"suites": changed})
        with mock.patch.object(regression, "TARGET_RETIREMENT_REQUIRED", {"storage": set(), "service": set()}):
            with self.assertRaisesRegex(ValueError, "inventory is incomplete"):
                regression.check_target_retirement({"suites": rows})

    def test_ready_loop_stop_race_is_normal_but_child_and_action_failures_propagate(self):
        source = Path(__file__).parent.parent / "cluster/native-v2.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        loops = [node for node in ast.walk(main) if isinstance(node, ast.While)
                 and isinstance(node.test, ast.UnaryOp) and isinstance(node.test.operand, ast.Call)
                 and ast.unparse(node.test.operand.func) == "cluster.halt.wait"]
        self.assertEqual(len(loops), 1)
        actual = compile(ast.fix_missing_locations(ast.Module(body=loops, type_ignores=[])), str(source), "exec")
        for failure in (None, "child", "action"):
            halt = SimpleNamespace(stopped=False, calls=0)
            def wait(_seconds):
                halt.calls += 1
                halt.stopped = True  # stop arrives immediately after wait returned false
                return halt.calls > 1
            def cancellation_guard():
                if halt.stopped:
                    raise InterruptedError("normal ready-loop stop")
            def child_health():
                if failure == "child":
                    raise RuntimeError("unexpected owned child exit")
            def action():
                if failure == "action":
                    cancellation_guard()
            cluster = SimpleNamespace(halt=SimpleNamespace(wait=wait), healthy=cancellation_guard,
                managed_execute_one=lambda: None,
                fault_control=SimpleNamespace(execute_one=action, healthy=child_health))
            if failure is None:
                exec(actual, {"cluster": cluster})
                self.assertEqual(halt.calls, 2)
            else:
                with self.assertRaises(RuntimeError if failure == "child" else InterruptedError):
                    exec(actual, {"cluster": cluster})

    def test_backend_requires_one_successful_actual_cpp_property(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "storage.xml"
            case = ('<testcase classname="TestEcCodec" name="IndependentGoldenVectorEmptyInputAndOwnedOutput" '
                    'status="run" result="completed"><properties>{}</properties>{}</testcase>')
            prop = '<property name="ec_codec_backend" value="{}"/>'
            for backend in ("scalar", "isal"):
                path.write_text("<testsuites>" + case.format(prop.format(backend), "") + "</testsuites>")
                self.assertEqual(regression.backend_property(path, backend), backend)
            for body in (
                "", case.format("", ""), case.format(prop.format("scalar"), ""),
                case.format(prop.format("isal") * 2, ""), case.format(prop.format("isal"), "<failure/>"),
                case.format(prop.format("isal"), "<skipped/>"), case.format(prop.format("isal"), "") * 2,
                case.format(prop.format("isal"), "").replace('status="run"', 'status="notrun"'),
            ):
                path.write_text("<testsuites>" + body + "</testsuites>")
                with self.subTest(body=body), self.assertRaises(ValueError):
                    regression.backend_property(path, "isal")

    def test_native_receipt_rejects_omission_changed_binary_and_incomplete_commands(self):
        build = Path("/fixed/build")
        built = {"binaries": {name: str(index) * 64 for index, name in enumerate(regression.TARGETS)}}
        suites = []
        for kind, target in zip(("storage", "service", "client"), regression.TARGETS):
            names = sorted(regression.MANDATORY) if kind == "storage" else (
                sorted(regression.CLIENT_MANDATORY) if kind == "client" else sorted(regression.SERVICE_MANDATORY))
            suites.append({"suite": kind, "status": "passed", "failures": [],
                           "binary": str(build / "tests" / target), "binary_sha256": built["binaries"][target],
                           "binary_sha256_after": built["binaries"][target],
                           "listed_tests": [{"name": name, "disabled": False} for name in names],
                           "xml_results": {"cases": [{"name": name, "executed": True, "failed": False,
                                                       "skipped": False} for name in names]},
                           "listing": {"exitcode": 0}, "execution": {"exitcode": 0}})
        original = {"status": "passed", "exitcode": 0, "failures": [], "suites": suites}
        regression.check_suites(original, build, built)
        # Remove each required case from both listing and XML so
        # a consistent but incomplete green receipt cannot pass the gate.
        for index, expected in enumerate(suites):
            kind = expected["suite"]
            listed = {row["name"] for row in expected["listed_tests"]}
            self.assertLessEqual(regression.TRANSPORT_REQUIRED[kind], listed)
            for name in sorted(listed):
                for failure in ("missing", "skipped", "failed", "unexecuted", "duplicate"):
                    value = copy.deepcopy(original)
                    suite = value["suites"][index]
                    cases = suite["xml_results"]["cases"]
                    case = next(row for row in cases if row["name"] == name)
                    if failure == "missing":
                        suite["listed_tests"] = [row for row in suite["listed_tests"] if row["name"] != name]
                        cases.remove(case)
                    elif failure == "duplicate":
                        suite["listed_tests"].append({"name": name, "disabled": False})
                        cases.append(dict(case))
                    elif failure == "unexecuted":
                        case["executed"] = False
                    else:
                        case[failure] = True
                    with self.subTest(kind=kind, case=name, failure=failure), self.assertRaises(ValueError):
                        regression.check_suites(value, build, built)
        def omit_window_two_recovery(receipt):
            service = receipt["suites"][1]
            name = "TestEcNativeRepairService.WindowTwoLostAppendReplyRecoversBothOriginalTargets"
            service["listed_tests"] = [row for row in service["listed_tests"] if row["name"] != name]
            service["xml_results"]["cases"] = [row for row in service["xml_results"]["cases"] if row["name"] != name]
        changes = [
            lambda r: r["suites"].pop(),
            lambda r: r["suites"][0].update(binary_sha256_after="f" * 64),
            lambda r: r["suites"][0]["execution"].update(timed_out=True),
            lambda r: r["suites"][0]["execution"].update(termination={"leader_reaped": True}),
            lambda r: r["suites"][0]["xml_results"]["cases"][0].update(skipped=True),
            lambda r: (r["suites"][0]["listed_tests"].pop(), r["suites"][0]["xml_results"]["cases"].pop()),
            lambda r: (r["suites"][2]["listed_tests"].pop(), r["suites"][2]["xml_results"]["cases"].pop()),
            omit_window_two_recovery,
        ]
        for change in changes:
            value = copy.deepcopy(original)
            change(value)
            with self.assertRaises(ValueError):
                regression.check_suites(value, build, built)

    def test_system_profile_does_not_modify_default_budget_module(self):
        native = load("untouched_native_budget", "job-budget.py")
        system = budget.budget_module()
        self.assertEqual(native.REF, "refs/heads/feat/ec-distributed")
        self.assertEqual((native.REQUIRED_MINUTES, native.LAB_STEP_MINUTES), (50, 45))
        self.assertEqual(system.REF, "refs/heads/feat/ec-system-acceptance")
        self.assertEqual((system.REQUIRED_MINUTES, system.LAB_STEP_MINUTES), (90, 80))
        self.assertNotEqual(native.RECORD_NAME, system.RECORD_NAME)
        target = budget.budget_module("target-meta")
        self.assertEqual(target.REF, "refs/heads/feat/ec-target-meta")
        self.assertEqual(target.JOB_MINUTES, 350)
        self.assertNotEqual(target.RECORD_NAME, system.RECORD_NAME)
        self.assertNotEqual(target.BODY_NAME, system.BODY_NAME)
        self.assertEqual(system.REF, "refs/heads/feat/ec-system-acceptance")
        with self.assertRaises(ValueError):
            budget.budget_module("arbitrary")

        # Exercise the actual wrapper with the loaded base's exception class.
        # A same-named foreign exception is not a trusted base gate message.
        foreign_gate = type("GateError", (ValueError,), {})
        reasons = {"context": "unexpected hosted job context",
                   "record": "GitHub API unavailable after bounded retries",
                   "check": "budget receipt context or constants differ"}
        for phase, reason in reasons.items():
            for kind in ("gate", "unknown", "foreign"):
                actual = budget.budget_module("target-meta")
                secret = "untrusted exception: environment=private HTTP-body=private"
                error = (actual.GateError(reason) if kind == "gate" else
                         RuntimeError(secret) if kind == "unknown" else foreign_gate(secret))
                calls = {"context": mock.Mock(return_value=(Path("/private"), {})),
                         "record": mock.Mock(return_value=0), "check": mock.Mock(return_value=0)}
                calls[phase].side_effect = error
                argv = ["budget", "check" if phase == "check" else "record", "--profile", "target-meta"]
                if phase == "check":
                    argv += ["--stage", "core"]
                with self.subTest(phase=phase, kind=kind), \
                     mock.patch.object(budget.sys, "argv", argv), \
                     mock.patch.object(budget, "budget_module", return_value=actual), \
                     mock.patch.object(actual, "context", calls["context"]), \
                     mock.patch.object(actual, "record", calls["record"]), \
                     mock.patch.object(budget, "check", calls["check"]), \
                     contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(budget.main(), 1)
                printed = json.loads(output.getvalue())
                expected = {"status": "system-budget-gate-failed", "error_type": type(error).__name__}
                if kind == "gate":
                    expected["detail"] = reason
                self.assertEqual(printed, expected)
                self.assertNotIn(secret, output.getvalue())
                self.assertEqual(calls["context"].call_count, 1)
                self.assertEqual(calls["record"].call_count, int(phase == "record"))
                self.assertEqual(calls["check"].call_count, int(phase == "check"))

    def test_file_and_spare_gates_keep_the_verified_anchor_and_exact_boundaries(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "base.py"
            path.write_bytes(b"bound base")
            identity = {"run_id": "7", "attempt": "1", "system_driver_sha256": "wrapper"}
            row = {"driver_sha256": "digest", "job_id": 91}
            base = SimpleNamespace(__file__=str(path), RECORD_NAME="receipt", BODY_NAME="body", MAX_BODY=100,
                NANO=1_000_000_000, digest=lambda _: "digest", read_private=mock.Mock(return_value=b"body"),
                parse_json=lambda _: row, require=regression.require, clock=lambda: 77,
                remaining=mock.Mock())
            for stage, minutes, step in (("repair", 80, 75), ("file", 90, 45), ("spare", 40, 35),
                                         ("regression", 40, 35), ("service-contracts", 80, 75),
                                         ("target-meta", 80, 75), ("core", 100, 95), ("matrix", 100, 95)):
                for delta, expected in ((0, 0), (-1, 1)):
                    base.remaining.return_value = minutes * 60 * base.NANO + delta
                    with contextlib.redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(budget.check(base, Path(temp), identity, stage), expected)
                    base.remaining.assert_called_with(row, b"body", identity, 77)
                    printed = json.loads(output.getvalue())
                    self.assertEqual(printed["required_seconds"], minutes * 60)
                    self.assertEqual(printed["step_minutes"], step)
                    self.assertEqual(printed["stage"], stage)
            row["driver_sha256"] = "changed"
            with self.assertRaises(ValueError):
                budget.check(base, Path(temp), identity, "file")

    def test_retirement_fix_branch_is_explicit_and_keeps_public_job_identity_gate(self):
        for ref in ("refs/heads/fix/ec-meta-reflection", "refs/heads/fix/ec-repair-recovery"):
            self.assertEqual(budget.budget_module("target-meta", ref=ref).REF, ref)
            with self.assertRaises(ValueError):
                budget.budget_module("system", ref=ref)
        for stage in ("service-contracts", "matrix"):
            with mock.patch.object(budget.sys, "argv", ["budget", "check", "--profile", "system",
                                                         "--stage", stage]), \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                budget.main()
        ref = "refs/heads/fix/ec-retirement-keys"
        fixed = budget.budget_module("target-meta", ref=ref)
        self.assertEqual(fixed.REF, ref)
        self.assertEqual(fixed.JOB, "native")
        self.assertEqual(fixed.JOB_MINUTES, 350)
        self.assertEqual(fixed.RECORD_NAME, "ec-target-meta-job-budget.json")
        self.assertEqual(budget.budget_module("target-meta").REF, "refs/heads/feat/ec-target-meta")
        for profile, other in (("system", ref), ("target-meta", "refs/heads/main"),
                               ("target-meta", "refs/heads/fix/unreviewed"), ("target-meta", "")):
            with self.subTest(profile=profile, ref=other), self.assertRaises(ValueError):
                budget.budget_module(profile, ref=other)
        owned = SimpleNamespace(context=mock.Mock(return_value=(Path("/private"), {})),
                                digest=lambda _: "wrapper", record=mock.Mock(return_value=0))
        with mock.patch.dict(budget.os.environ, {"GITHUB_REF": ref}), \
             mock.patch.object(budget.sys, "argv", ["budget", "record", "--profile", "target-meta"]), \
             mock.patch.object(budget, "budget_module", return_value=owned) as selected:
            self.assertEqual(budget.main(), 0)
            selected.assert_called_once_with("target-meta", ref=ref)
            owned.context.assert_called_once_with()
            owned.record.assert_called_once_with(Path("/private"), {"system_driver_sha256": "wrapper"})


class BudgetApiRequests(unittest.TestCase):
    TOKEN = "explicitly-fake-budget-token.123"

    def setUp(self):
        self.base = load("checked_authenticated_budget", "job-budget.py")
        self.identity = {"repo": "ena0828/3FS-EC", "run_id": "123", "attempt": "2",
                         "head_sha": "a" * 40, "runner_name": "owned-runner", "job_name": "native",
                         "uid": 1001, "gid": 1001, "boot_id": "fixed-boot", "time_namespace": "time:[7]"}
        self.url = "https://api.github.com/repos/ena0828/3FS-EC/actions/runs/123/attempts/2/jobs?per_page=100&page=1"
        self.job = {"id": 456, "name": "native", "run_id": 123, "head_sha": "a" * 40,
                    "runner_name": "owned-runner", "runner_id": 789, "status": "in_progress",
                    "conclusion": None, "run_url": "https://api.github.com/repos/ena0828/3FS-EC/actions/runs/123",
                    "started_at": "2026-11-14T09:59:30Z"}
        self.data = json.dumps({"total_count": 1, "jobs": [self.job]}).encode()
        real_datetime = self.base.dt.datetime

        class FixedDatetime(real_datetime):
            @classmethod
            def now(cls, tz=None):
                value = cls(2026, 11, 14, 10, 0, 0, tzinfo=self.base.dt.timezone.utc)
                return value.astimezone(tz) if tz is not None else value.replace(tzinfo=None)

        self.fixed_datetime = FixedDatetime

    def reply(self, *, data=None, url=None, date="Sat, 14 Nov 2026 10:00:00 GMT", age="0"):
        response = mock.MagicMock()
        response.status = 200
        response.geturl.return_value = self.url if url is None else url
        response.headers = {"Date": date, "Age": age}
        body = self.data if data is None else data
        response.read.side_effect = lambda limit: body[:limit]
        response.__enter__.return_value = response
        response.__exit__.side_effect = lambda *_: response.close() and False
        return response

    @contextlib.contextmanager
    def session(self, response=None, *, failures=None, token=TOKEN, clocks=(1_000_000_000, 2_000_000_000)):
        opener = mock.Mock()
        if failures is not None:
            opener.open.side_effect = failures
        else:
            opener.open.return_value = response if response is not None else self.reply()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {} if token is None else {"EC_JOB_BUDGET_TOKEN": token},
                                                clear=True))
            factory = stack.enter_context(mock.patch.object(self.base.urllib.request, "build_opener", return_value=opener))
            deadline = stack.enter_context(mock.patch.object(self.base, "request_deadline", side_effect=contextlib.nullcontext))
            stack.enter_context(mock.patch.object(self.base, "clock", side_effect=clocks))
            stack.enter_context(mock.patch.object(self.base.dt, "datetime", self.fixed_datetime))
            sleep = stack.enter_context(mock.patch.object(self.base.time, "sleep"))
            output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            yield SimpleNamespace(opener=opener, factory=factory, deadline=deadline, sleep=sleep, output=output)

    def test_authenticated_fetch_uses_exact_get_and_keeps_token_out_of_evidence(self):
        response = self.reply()
        with self.session(response) as calls:
            result = self.base.fetch(self.identity)
            self.assertNotIn("EC_JOB_BUDGET_TOKEN", os.environ)
        request = calls.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, self.url)
        self.assertEqual(request.get_method(), "GET")
        self.assertIsNone(request.data)
        self.assertEqual(dict((key.lower(), value) for key, value in request.header_items()), {
            "accept": "application/vnd.github+json", "x-github-api-version": self.base.API_VERSION,
            "user-agent": "3FS-EC-job-budget", "cache-control": "no-cache", "pragma": "no-cache",
            "authorization": "Bearer " + self.TOKEN})
        calls.opener.open.assert_called_once_with(request, timeout=20)
        handlers = calls.factory.call_args.args
        self.assertEqual(len(handlers), 2)
        self.assertIsInstance(handlers[0], self.base.urllib.request.ProxyHandler)
        self.assertEqual(handlers[0].proxies, {})
        self.assertIsInstance(handlers[1], self.base.NoRedirect)
        response.read.assert_called_once_with((2 << 20) + 1)
        response.close.assert_called_once_with()
        calls.deadline.assert_called_once_with()
        calls.sleep.assert_not_called()
        self.assertEqual(result, (self.data, self.job, "Sat, 14 Nov 2026 10:00:00 GMT",
                                  1_000_000_000, 2_000_000_000, 93_000_000_000))
        self.assertEqual(calls.output.getvalue(), "")
        self.assertNotIn(self.TOKEN, json.dumps([result[0].decode(), *result[1:]]))

    def test_missing_or_invalid_token_is_removed_and_rejected_before_opener(self):
        for token in (None, "", "fake\ncredential", "fake\rcredential", "fake credential", "x" * 4097):
            with self.subTest(token_kind=type(token).__name__, length=0 if token is None else len(token)):
                with self.session(token=token) as calls:
                    with self.assertRaisesRegex(self.base.GateError, "token missing or invalid"):
                        self.base.fetch(self.identity)
                    self.assertNotIn("EC_JOB_BUDGET_TOKEN", os.environ)
                calls.factory.assert_not_called()
                calls.opener.open.assert_not_called()
                calls.deadline.assert_not_called()
                calls.sleep.assert_not_called()
                self.assertEqual(calls.output.getvalue(), "")

    def test_three_api_failures_are_bounded_classified_and_do_not_leak(self):
        for status in (403, 429, True, 700):
            with self.subTest(status=status):
                body = io.BytesIO((self.TOKEN + " private response body").encode())
                http_error = self.base.urllib.error.HTTPError(self.url, status, self.TOKEN,
                                                             {"Secret": self.TOKEN}, body)
                failures = [http_error, TimeoutError(self.TOKEN), self.base.urllib.error.URLError(self.TOKEN)]
                with self.session(failures=failures, clocks=(1, 2, 3)) as calls:
                    with self.assertRaisesRegex(self.base.GateError, "GitHub API unavailable after bounded retries") as caught:
                        self.base.fetch(self.identity)
                    self.assertNotIn("EC_JOB_BUDGET_TOKEN", os.environ)
                self.assertTrue(body.closed)
                self.assertEqual(calls.factory.call_count, 1)
                self.assertEqual(calls.opener.open.call_count, 3)
                self.assertEqual(calls.deadline.call_count, 3)
                self.assertEqual(calls.sleep.call_args_list, [mock.call(1), mock.call(1)])
                requests = [call.args[0] for call in calls.opener.open.call_args_list]
                self.assertTrue(all(request is requests[0] and request.full_url == self.url for request in requests))
                expected_status = status if type(status) is int and 100 <= status <= 599 else None
                self.assertEqual([json.loads(line) for line in calls.output.getvalue().splitlines()], [
                    {"status": "job-api-request-failed", "attempt": 1,
                     "failure": {"kind": "http", "status_code": expected_status}},
                    {"status": "job-api-request-failed", "attempt": 2, "failure": {"kind": "timeout"}},
                    {"status": "job-api-request-failed", "attempt": 3, "failure": {"kind": "transport"}}])
                self.assertNotIn(self.TOKEN, calls.output.getvalue() + str(caught.exception))
                self.assertNotIn("private response body", calls.output.getvalue())

    def test_invalid_response_identity_or_freshness_fails_once_without_fallback(self):
        wrong_job = dict(self.job, head_sha="b" * 40)
        cases = [
            (self.reply(data=json.dumps({"total_count": 1, "jobs": [wrong_job]}).encode()), "uniquely match"),
            (self.reply(date="Sat, 14 Nov 2026 10:02:00 GMT"), "not plausibly fresh"),
            (self.reply(url="https://example.invalid/elsewhere"), "unexpected API response"),
            (self.reply(age="1"), "cached API response refused"),
            (self.reply(data=b"x" * ((2 << 20) + 1)), "oversized API response"),
        ]
        for response, reason in cases:
            with self.subTest(reason=reason), self.session(response) as calls:
                with self.assertRaisesRegex(self.base.GateError, reason):
                    self.base.fetch(self.identity)
                self.assertNotIn("EC_JOB_BUDGET_TOKEN", os.environ)
                calls.opener.open.assert_called_once()
                calls.sleep.assert_not_called()
                response.close.assert_called_once_with()
                self.assertEqual(calls.output.getvalue(), "")

    def test_redirect_handler_closes_response_and_never_reissues_bearer(self):
        response = io.BytesIO((self.TOKEN + " redirect body").encode())
        with self.session() as calls:
            def redirect(request, timeout):
                self.assertEqual(request.full_url, self.url)
                self.assertEqual(timeout, 20)
                handler = calls.factory.call_args.args[1]
                return handler.redirect_request(request, response, 302, self.TOKEN,
                                                {"Location": "https://example.invalid/elsewhere"},
                                                "https://example.invalid/elsewhere")
            calls.opener.open.side_effect = redirect
            with self.assertRaisesRegex(self.base.GateError, "API redirect refused"):
                self.base.fetch(self.identity)
            self.assertNotIn("EC_JOB_BUDGET_TOKEN", os.environ)
        self.assertTrue(response.closed)
        calls.opener.open.assert_called_once()
        calls.sleep.assert_not_called()
        self.assertEqual(calls.output.getvalue(), "")

    def test_record_and_remaining_check_keep_complete_evidence_without_token(self):
        parent = Path("/private-budget-fixture")
        written = {}
        def save(path, data):
            self.assertNotIn(path, written)
            written[path] = data
        with self.session() as calls, mock.patch.object(self.base.os.path, "lexists", return_value=False), \
             mock.patch.object(self.base, "write_new", side_effect=save):
            self.assertEqual(self.base.record(parent, self.identity), 0)
            self.assertNotIn("EC_JOB_BUDGET_TOKEN", os.environ)
        self.assertEqual(set(written), {parent / self.base.BODY_NAME, parent / self.base.RECORD_NAME})
        data = written[parent / self.base.BODY_NAME]
        value = json.loads(written[parent / self.base.RECORD_NAME])
        self.assertEqual(data, self.data)
        self.assertEqual(value["identity"], self.identity)
        self.assertEqual(value["raw_sha256"], self.base.digest(data))
        self.assertEqual(value["job_id"], 456)
        self.assertEqual(value["started_at"], self.job["started_at"])
        self.assertNotIn(self.TOKEN, b"".join(written.values()).decode() + calls.output.getvalue())
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(self.base.urllib.request, "build_opener") as opener, \
             mock.patch.object(self.base, "read_private", side_effect=lambda path, limit: written[path]), \
             mock.patch.object(self.base, "clock", return_value=3_000_000_000), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(self.base.remaining(value, data, self.identity, 3_000_000_000), 20_906_000_000_000)
            self.assertEqual(self.base.check(parent, self.identity), 0)
            with self.assertRaises(self.base.GateError):
                self.base.remaining(value, data, dict(self.identity, head_sha="b" * 40), 3_000_000_000)
            with self.assertRaises(self.base.GateError):
                self.base.remaining(value, data + b" ", self.identity, 3_000_000_000)
            opener.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["status"], "admitted")
        self.assertNotIn(self.TOKEN, output.getvalue())


if __name__ == "__main__":
    unittest.main()

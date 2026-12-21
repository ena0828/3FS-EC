#!/usr/bin/env python3
"""Offline builder contracts; fake CMake/ELF tools, real temporary Git and locks.

Run with Python 3 on Linux. These tests never build or download FoundationDB.
"""
from contextlib import ExitStack, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().with_name("build-fdb-client.py")
spec = importlib.util.spec_from_file_location("fdb_builder", SCRIPT)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class SourceContract(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="fdb-source-test-")
        self.addCleanup(temporary.cleanup)
        self.source = Path(temporary.name).resolve()
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Builder Fixture")
        self.files = {}
        for name in sorted(builder.FILES):
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"before\n")
            self.files[name] = {state + "_sha256": hashlib.sha256(data).hexdigest()
                                for state, data in (("before", b"before\n"), ("after", b"after\n"))}
        (self.source / "other.txt").write_bytes(b"untouched\n")
        self.git("add", ".")
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", "Fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        patcher = mock.patch.object(builder, "COMMIT", self.commit)
        patcher.start()
        self.addCleanup(patcher.stop)

    def git(self, *arguments):
        return subprocess.check_output(["git", "-c", "core.autocrlf=false", *arguments], cwd=self.source)

    def check(self):
        return builder.check_source(self.source, {"files": self.files})

    def patched(self):
        for name in self.files:
            (self.source / name).write_bytes(b"after\n")

    def test_accept_pristine_and_full_patch(self):
        self.assertEqual(self.check()[0], "before")
        self.patched()
        self.assertEqual(self.check()[0], "after")

    def test_reject_wrong_commit(self):
        with mock.patch.object(builder, "COMMIT", "0" * 40), self.assertRaises(ValueError):
            self.check()

    def test_reject_partial_patch(self):
        (self.source / next(iter(self.files))).write_bytes(b"after\n")
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_modified_patch(self):
        self.patched()
        (self.source / next(iter(self.files))).write_bytes(b"different\n")
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_other_tracked_change(self):
        (self.source / "other.txt").write_bytes(b"different\n")
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_staged_patch(self):
        self.patched()
        self.git("add", next(iter(self.files)))
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_untracked_file(self):
        (self.source / "untracked.txt").write_bytes(b"new\n")
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_hidden_index_changes(self):
        for option in ("assume-unchanged", "skip-worktree"):
            with self.subTest(option=option):
                self.git("update-index", "--" + option, "other.txt")
                try:
                    with self.assertRaisesRegex(ValueError, "index must not hide"):
                        self.check()
                finally:
                    self.git("update-index", "--no-" + option, "other.txt")

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires POSIX file modes")
    def test_reject_mode_change(self):
        self.git("config", "core.filemode", "true")
        path = self.source / next(iter(self.files))
        path.chmod(path.stat().st_mode | 0o111)
        with self.assertRaises(ValueError):
            self.check()


class RecipeContract(unittest.TestCase):
    def test_repository_patch_matches_lock(self):
        builder.load_lock()

    def test_definitions(self):
        self.assertEqual(builder.definitions(["-DBOOST_ROOT:PATH=/fixture"]), {"BOOST_ROOT": "/fixture"})
        for arguments in (["-DSTATIC_LINK_LIBCXX=ON"], ["--fresh"],
                          ["-DBOOST_ROOT=a", "-DBOOST_ROOT=b"], ["-DCMAKE_GENERATOR=Make"]):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                builder.definitions(arguments)

    def test_cache_compatibility(self):
        with tempfile.TemporaryDirectory(prefix="fdb-cache-test-") as temporary:
            root = Path(temporary).resolve()
            source, build = root / "source", root / "build"
            source.mkdir()
            build.mkdir()
            self.assertEqual(builder.check_cache(build, source, {}), {})
            (build / ".fdb-client-build.lock").touch()
            self.assertEqual(builder.check_cache(build, source, {}), {})
            (build / "unknown").touch()
            with self.assertRaises(ValueError):
                builder.check_cache(build, source, {})
            compiler = Path(sys.executable).resolve()
            cache = build / "CMakeCache.txt"
            cache.write_text("CMAKE_HOME_DIRECTORY:INTERNAL=" + str(source) + "\n"
                             "CMAKE_GENERATOR:INTERNAL=Ninja\n"
                             "CMAKE_CXX_COMPILER:FILEPATH=" + str(compiler) + "\n")
            builder.check_cache(build, source, {"CMAKE_CXX_COMPILER": str(compiler)})
            with self.assertRaises(ValueError):
                builder.check_cache(build, root, {})
            with self.assertRaises(ValueError):
                builder.check_cache(build, source, {"CMAKE_CXX_COMPILER": shutil.which("git")})
            cache.write_text(cache.read_text().replace("Ninja", "Unix Makefiles"))
            with self.assertRaises(ValueError):
                builder.check_cache(build, source, {})


@unittest.skipUnless(sys.platform.startswith("linux"), "builder uses Linux directory flock")
class BuildTransaction(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="fdb-publication-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source, self.build, self.output = (self.root / name for name in ("source", "build", "output"))
        for path in (self.source, self.build, self.output):
            path.mkdir()
        for name, root in (("fdb_c.h", self.source), ("fdb_c_types.h", self.source),
                           ("fdb_c_options.g.h", self.build), ("fdb_c_apiversion.g.h", self.build)):
            path = root / "bindings/c/foundationdb" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("fixture " + name + "\n").encode())
        self.library = self.build / "lib/libfdb_c.so"
        self.library.parent.mkdir()
        self.library.write_bytes(b"first library")
        cache = dict(builder.FIXED, CMAKE_HOME_DIRECTORY=str(self.source), CMAKE_GENERATOR="Ninja",
                     CMAKE_C_COMPILER=sys.executable, CMAKE_CXX_COMPILER=sys.executable,
                     CMAKE_MAKE_PROGRAM=sys.executable)
        (self.build / "CMakeCache.txt").write_text("".join(key + ":STRING=" + value + "\n"
                                                          for key, value in cache.items()))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(sys, "argv", [str(SCRIPT), "--source", str(self.source),
                                                                "--build", str(self.build),
                                                                "--output", str(self.output)]))
        # The production entry point requires a normal user; contract tests can
        # also run in container CI where the test process is root.
        self.stack.enter_context(mock.patch.object(os, "getuid", return_value=1000))
        self.stack.enter_context(mock.patch.object(os, "geteuid", return_value=1000))
        self.source_check = self.stack.enter_context(mock.patch.object(
            builder, "check_source", return_value=("after", {"fixture": "unchanged"})))
        self.run = self.stack.enter_context(mock.patch.object(builder.subprocess, "run"))
        self.stack.enter_context(mock.patch.object(builder, "capture", side_effect=self.capture))
        self.stack.enter_context(redirect_stdout(io.StringIO()))
        self.fail_versions = False

    def capture(self, arguments, cwd=None):
        if str(arguments[0]) == "readelf":
            return b"Shared library: [libstdc++.so.6]\n"
        if str(arguments[0]) == "nm":
            return b"0 T fdb_run_network\n0 T fdb_stop_network\n0 T fdb_setup_network\n"
        if self.fail_versions:
            raise subprocess.CalledProcessError(1, arguments)
        return b"fixture version\n"

    def manifest(self):
        return json.loads((self.output / "manifest.json").read_text())

    def test_success_publishes_library_and_four_headers(self):
        builder.main()
        manifest = self.manifest()
        self.assertEqual(Path(manifest["library"]["path"]).read_bytes(), b"first library")
        self.assertTrue(manifest["incremental_cache_present"])
        self.assertEqual(set(manifest["headers"]),
                         {"fdb_c.h", "fdb_c_types.h", "fdb_c_options.g.h", "fdb_c_apiversion.g.h"})
        for name, record in manifest["headers"].items():
            path = Path(manifest["include_directory"]) / "foundationdb" / name
            self.assertEqual(str(path), record["path"])
            self.assertEqual(builder.sha(path), record["sha256"])
        self.assertEqual(len(self.run.call_args_list), 2)
        self.assertEqual(self.run.call_args_list[1].args[0][-4:], ["--target", "fdb_c", "--parallel", "2"])

    def test_post_copy_failure_preserves_publication_and_retry(self):
        builder.main()
        previous_bytes = (self.output / "manifest.json").read_bytes()
        previous = self.manifest()
        self.library.write_bytes(b"second library")
        self.fail_versions = True
        with self.assertRaises(subprocess.CalledProcessError):
            builder.main()
        self.assertEqual((self.output / "manifest.json").read_bytes(), previous_bytes)
        self.assertEqual(Path(previous["library"]["path"]).read_bytes(), b"first library")
        self.assertEqual(len(list(self.output.glob("failure-*.json"))), 1)
        self.fail_versions = False
        builder.main()
        current = self.manifest()
        self.assertNotEqual(previous["library"]["path"], current["library"]["path"])
        self.assertEqual(Path(current["library"]["path"]).read_bytes(), b"second library")
        self.assertEqual(Path(previous["library"]["path"]).read_bytes(), b"first library")
        self.assertFalse((self.output / "libfdb_c.so").exists())

    def test_missing_header_preserves_publication(self):
        builder.main()
        previous = (self.output / "manifest.json").read_bytes()
        (self.build / "bindings/c/foundationdb/fdb_c_apiversion.g.h").unlink()
        with self.assertRaisesRegex(ValueError, "Missing client artifact"):
            builder.main()
        self.assertEqual((self.output / "manifest.json").read_bytes(), previous)

    def test_manifest_replace_failure_preserves_publication(self):
        builder.main()
        previous = (self.output / "manifest.json").read_bytes()
        replace = Path.replace

        def fail_current(path, target):
            if Path(target) == self.output / "manifest.json":
                raise OSError("fixture publication failure")
            return replace(path, target)

        with mock.patch.object(Path, "replace", fail_current), self.assertRaises(OSError):
            builder.main()
        self.assertEqual((self.output / "manifest.json").read_bytes(), previous)

    def test_changed_dependency_lock_blocks_publication(self):
        original_sha = builder.sha
        built = False

        def mark_built(arguments, **kwargs):
            nonlocal built
            if arguments[1] == "--build":
                built = True

        def changing_sha(path):
            return "0" * 64 if built and Path(path) == builder.LOCK else original_sha(path)

        self.run.side_effect = mark_built
        with mock.patch.object(builder, "sha", side_effect=changing_sha):
            with self.assertRaisesRegex(ValueError, "Dependency lock or patch changed"):
                builder.main()
        self.assertFalse((self.output / "manifest.json").exists())

    def test_source_change_during_build_blocks_publication(self):
        self.source_check.side_effect = [("after", {"fixture": "unchanged"}),
                                         ("after", {"fixture": "unchanged"}),
                                         ("after", {"fixture": "changed"})]
        with self.assertRaisesRegex(ValueError, "Source changed during"):
            builder.main()
        self.assertFalse((self.output / "manifest.json").exists())

    def test_source_change_before_publication_blocks_publication(self):
        self.source_check.side_effect = [("after", {"fixture": "unchanged"})] * 3 + [
            ("after", {"fixture": "changed"})]
        with self.assertRaisesRegex(ValueError, "Source changed before publication"):
            builder.main()
        self.assertFalse((self.output / "manifest.json").exists())

    def test_source_build_output_contention_precedes_mutation(self):
        for directory in (self.source, self.build, self.output):
            with self.subTest(directory=directory), builder.directory_lock(directory):
                with self.assertRaisesRegex(ValueError, "Another client build"):
                    builder.main()
                self.source_check.assert_not_called()
                self.run.assert_not_called()
                self.assertFalse((self.output / "build-owner.json").exists())
        # ExitStack must release previously acquired locks on every failure.
        builder.main()

    def test_legacy_build_lock_precedes_mutation(self):
        import fcntl
        with (self.build / ".fdb-client-build.lock").open("a") as guard:
            fcntl.flock(guard.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                builder.main()
        self.source_check.assert_not_called()
        self.assertFalse((self.output / "build-owner.json").exists())
        builder.main()

    def test_reject_foreign_output_owner(self):
        (self.output / "build-owner.json").write_text('{"schema": 999}')
        with self.assertRaisesRegex(ValueError, "Output belongs"):
            builder.main()
        self.run.assert_not_called()

    def test_reject_nested_output(self):
        for output in (self.build, self.build / "output", self.root):
            with self.subTest(output=output), mock.patch.object(
                    sys, "argv", [str(SCRIPT), "--source", str(self.source),
                                  "--build", str(self.build), "--output", str(output)]):
                with self.assertRaises(ValueError):
                    builder.main()
        self.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()

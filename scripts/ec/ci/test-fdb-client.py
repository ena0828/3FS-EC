#!/usr/bin/env python3
"""Accept a built FDB client using an owned, healthy loopback database on Linux.

Runs ClientLifecycle.cc under ASan/UBSan/LSan, including a 113-byte positive
control. This does not inject network failures or accept an existing cluster.
All evidence is retained. Database files may use a separate new directory;
the instrumented probe is always compiled and executed from --output.
"""
import argparse
import contextlib
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[3]
PROBE = ROOT / "tests/fdb/ClientLifecycle.cc"
LOCK = ROOT / "patches/foundationdb-7.3.77-client-shutdown.json"
MODES = ("shared", "reset", "cancel", "destroy", "future_cancel")
HEADERS = {"fdb_c.h", "fdb_c_types.h", "fdb_c_options.g.h", "fdb_c_apiversion.g.h"}
EVIDENCE_SUFFIXES = {".json", ".jsonl", ".log", ".xml", ".cluster"}
ASAN = "halt_on_error=1:abort_on_error=0:exitcode=86:detect_leaks=1:allocator_may_return_null=1:detect_stack_use_after_return=1:fast_unwind_on_malloc=0"
UBSAN = "halt_on_error=1:print_stacktrace=1:report_error_type=1"
LSAN = "report_objects=1:exitcode=86"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def executable(value):
    found = shutil.which(str(value))
    require(found is not None, "Executable not found: " + str(value))
    # Preserve clang++/g++ argv[0] when they are symlinks to a shared driver.
    result = Path(os.path.abspath(found))
    require(result.is_file() and os.access(result, os.X_OK), "Not executable: " + str(result))
    return result


def clean_env(tmp, directories, cxx=None):
    tmp.mkdir(parents=True, exist_ok=True)
    paths = ([str(cxx.parent)] if cxx else []) + ["/usr/bin", "/bin"]
    result = {"PATH": os.pathsep.join(paths), "LANG": "C", "LC_ALL": "C",
              "TMPDIR": str(tmp), "HOME": str(Path.home())}
    if directories:
        result["LD_LIBRARY_PATH"] = os.pathsep.join(map(str, directories))
    return result


def run_logged(argv, log, env, cwd, timeout):
    """Only terminate the process group created by this invocation."""
    start = time.monotonic()
    with log.open("xb") as stream:
        process = subprocess.Popen(list(map(str, argv)), cwd=cwd, env=env,
                                   stdin=subprocess.DEVNULL, stdout=stream,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        try:
            rc = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            snapshot = {"pid": process.pid, "poll_before_termination": process.poll(), "tasks": {}}
            proc = Path("/proc") / str(process.pid)
            for name in ("status", "wchan"):
                try:
                    snapshot[name] = (proc / name).read_text()
                except OSError as error:
                    snapshot[name] = {"unavailable": str(error)}
            try:
                tasks = list((proc / "task").iterdir())
            except OSError:
                tasks = []
            for task in tasks:
                state = {}
                for name in ("status", "wchan"):
                    try:
                        state[name] = (task / name).read_text()
                    except OSError as error:
                        state[name] = {"unavailable": str(error)}
                snapshot["tasks"][task.name] = state
            save(log.with_suffix(".timeout.json"), snapshot)
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            rc = "timeout"
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
    return {"command": list(map(str, argv)), "rc": rc, "seconds": time.monotonic() - start,
            "log": str(log), "log_sha256": sha(log)}


def manifest_inputs(path):
    data = json.loads(path.read_text())
    lock = json.loads(LOCK.read_text())
    require(data.get("status") == "built", "Manifest is not a successful build")
    require(data.get("source_commit") == lock["upstream"]["git_commit"] and
            data.get("lock_sha256") == sha(LOCK) and
            data.get("patch_sha256") == lock["patch"]["sha256"],
            "Manifest does not match the checked-in dependency lock")
    require(data.get("source_files") == {name: item["after_sha256"] for name, item in lock["files"].items()},
            "Manifest source file identities do not match the full patch")
    for name, expected in {"CMAKE_BUILD_TYPE": "Release", "USE_LIBCXX": "OFF",
                           "STATIC_LINK_LIBCXX": "OFF", "USE_JEMALLOC": "OFF"}.items():
        require(data.get("recipe", {}).get(name) == expected, "Incompatible client recipe: " + name)
    library = Path(data["library"]["path"]).resolve(strict=True)
    include = Path(data["include_directory"]).resolve(strict=True)
    require(library.name == "libfdb_c.so", "Manifest library must have the canonical client filename")
    require(set(data.get("headers", {})) == HEADERS, "Manifest must package all four C API headers")
    files = [(library, data["library"])]
    for name, entry in data["headers"].items():
        header = Path(entry["path"]).resolve(strict=True)
        require(header == include / "foundationdb" / name, "Header outside packaged include directory")
        files.append((header, entry))
    for file, entry in files:
        require(file.is_file() and sha(file) == entry["sha256"] and file.stat().st_size == entry["bytes"],
                "Manifest artifact identity mismatch: " + str(file))
    return data, library, include, files


def database_capacity(root):
    """Measure the filesystem that will receive a new owned database directory."""
    require(not root.exists(), "Database root must be a new directory: " + str(root))
    parent = root.parent
    while not parent.exists():
        require(parent != parent.parent, "No existing ancestor for database root")
        parent = parent.parent
    require(parent.is_dir(), "Database root ancestor is not a directory: " + str(parent))
    usage = shutil.disk_usage(parent)
    mib = 1024 * 1024
    # Preserve the server's 5%/100 MiB limit and reserve 512 MiB above it.
    server_minimum = max(100 * mib, (usage.total + 19) // 20)
    required = server_minimum + 512 * mib
    return {"database_root": str(root), "measured_ancestor": str(parent),
            "total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free,
            "server_minimum_free_bytes": server_minimum, "headroom_bytes": 512 * mib,
            "required_free_bytes": required, "sufficient": usage.free >= required}


def require_database_capacity(capacity):
    require(capacity["sufficient"], "Insufficient database filesystem capacity: " +
            str(capacity["free_bytes"]) + " free bytes; require at least " +
            str(capacity["required_free_bytes"]) + " bytes at " + capacity["measured_ancestor"])


def preserve_database_evidence(root, output):
    """Copy diagnostics after server shutdown; never copy database data pages."""
    destination = output / "database-evidence"
    sources = []
    for source in sorted(root.rglob("*")):
        relative = source.relative_to(root)
        if (relative.parts[0] == "data" or source.is_symlink() or not source.is_file()
                or source.suffix not in EVIDENCE_SUFFIXES):
            continue
        if destination != root and destination in source.parents:
            continue
        sources.append((source, relative))
    files = {}
    for source, relative in sources:
        copied = destination / relative
        expected = sha(source)
        if copied != source:
            copied.parent.mkdir(parents=True, exist_ok=True)
            require(not copied.exists(), "Database evidence already exists: " + str(copied))
            shutil.copy2(source, copied)
        require(sha(copied) == expected, "Database evidence copy mismatch: " + str(relative))
        files[str(relative)] = {"sha256": expected, "bytes": copied.stat().st_size}
    return {"source_root": str(root), "destination": str(destination), "files": files,
            "database_pages_copied": False, "source_deleted": False}


@contextlib.contextmanager
def owned_cluster(root, server, cli, env, ownership=None):
    capacity = database_capacity(root)
    require_database_capacity(capacity)
    root.mkdir(parents=True)
    if ownership is not None:
        ownership["root_created"] = True
    save(root / "capacity.json", capacity)
    (root / "data").mkdir()
    (root / "trace").mkdir()
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    address = "127.0.0.1:" + str(port)
    cluster = root / "fdb.cluster"
    cluster.write_text("lifecycle:" + secrets.token_hex(12) + "@" + address + "\n")
    argv = [server, "-p", address, "-l", address, "-C", cluster, "-d", root / "data",
            "-L", root / "trace", "--memory", "1536MiB", "--cache-memory", "128MiB",
            "--logsize", "10MiB", "--maxlogssize", "100MiB"]
    process = None
    commands = []
    try:
        with (root / "server.log").open("xb") as stream:
            process = subprocess.Popen(list(map(str, argv)), cwd=root, env=env,
                                       stdin=subprocess.DEVNULL, stdout=stream,
                                       stderr=subprocess.STDOUT, start_new_session=True)
        require(process.poll() is None, "Owned server exited during startup")
        cli_base = [cli, "-C", cluster, "--exec"]
        configured = run_logged(cli_base + ["configure new single ssd logs=1 commit_proxies=1 grv_proxies=1 resolvers=1"],
                                root / "configure.log", env, root, 30)
        commands.append(configured)
        require(configured["rc"] == 0, "Owned database configuration failed")
        ready = False
        deadline = time.monotonic() + 60
        for index in range(30):
            require(process.poll() is None, "Owned server exited before readiness")
            if time.monotonic() >= deadline:
                break
            status = run_logged(cli_base + ["status json"], root / ("status-" + str(index) + ".log"),
                                env, root, min(10, max(1, deadline - time.monotonic())))
            commands.append(status)
            if status["rc"] == 0:
                try:
                    ready = json.loads(Path(status["log"]).read_text())["client"]["database_status"]["available"] is True
                except (ValueError, KeyError, TypeError):
                    pass
            if ready:
                break
            time.sleep(0.2)
        require(ready and process.poll() is None, "Owned database did not become available")
        yield cluster, process
    finally:
        forced = False
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                forced = True
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        save(root / "server-receipt.json", {"command": list(map(str, argv)), "cluster_file": str(cluster),
             "database_root": str(root), "capacity_at_startup": capacity,
             "cluster_sha256": sha(cluster), "server_rc": process.returncode if process else None,
             "forced_cleanup": forced, "commands": commands,
             "server_log_sha256": sha(root / "server.log") if (root / "server.log").exists() else None})


def validate_log(text, mode, arm, library, rc):
    errors = []

    def expect(condition, message):
        if not condition:
            errors.append(message)

    lose = arm == "lose"
    expect(rc == (86 if lose else 0), "unexpected process exit")
    expect(re.findall(r"^LOADED (.+)$", text, re.M) == [str(library)], "loaded client identity")
    expect(not re.search(r"LIFECYCLE_(?:FAILURE|CALLBACK_FAILURE)|runtime error:|"
                         r"ERROR: (?:AddressSanitizer|LeakSanitizer): (?!detected memory leaks)|"
                         r"(?:AddressSanitizer|UndefinedBehaviorSanitizer):DEADLYSIGNAL|"
                         r"SUMMARY: UndefinedBehaviorSanitizer:|unrecognized flag", text, re.I),
           "functional/sanitizer diagnostic")
    for marker in ("LIFECYCLE_DATA verified=1 cleaned=1", "LIFECYCLE_STOP stop_rc=0 network_rc=0 joined=1",
                   f"LIFECYCLE_DONE mode={mode} arm={arm} netRc=0 freed={0 if lose else 113}"):
        expect(text.splitlines().count(marker) == 1, "missing/duplicate " + marker)
    callbacks = re.findall(r"^LIFECYCLE_CALLBACKS registered=([1-9]\d*) exactly_once=([1-9]\d*)$", text, re.M)
    expect(len(callbacks) == 1 and callbacks[0][0] == callbacks[0][1], "callback counts")
    phases = {"ready_before_action", "ready_after_action"}
    if mode in ("reset", "cancel"):
        phases.add("reset_resumed")
    if mode in ("reset", "cancel", "destroy"):
        phases.add("submitted_then_action")
        expect(text.splitlines().count(f"LIFECYCLE_TRANSACTION_WATCH action={mode} rc=1025") == 1,
               "transaction watch cancellation")
    if mode == "future_cancel":
        phases.add("independent_after_future_cancel")
        expect(text.splitlines().count("LIFECYCLE_FUTURE_CANCEL pending_watch_rc=1101 ready_preserved=7") == 1,
               "future cancellation semantics")
    if mode == "cancel":
        expect(text.splitlines().count("LIFECYCLE_CANCELLED new_reads=7 commit=1 rc=1025") == 1,
               "cancelled transaction rejects new calls")
    results = re.findall(r"^LIFECYCLE_RESULT phase=(\w+) index=(\d+) ready_before=([01]) rc=(\d+) calls=(\d+)$", text, re.M)
    batches = re.findall(r"^LIFECYCLE_BATCH phase=(\w+) success=(\d+) cancelled=(\d+) observed_not_ready=(\d+)$", text, re.M)
    expect(len(results) == len(phases) * 7 and {r[0] for r in results} == phases, "result phase coverage")
    expect(len(batches) == len(phases) and {r[0] for r in batches} == phases, "batch phase coverage")
    for phase in phases:
        items = [r for r in results if r[0] == phase]
        expect(len(items) == 7 and {int(r[1]) for r in items} == set(range(7)), "result index coverage: " + phase)
        expect(all(r[4] == "1" and (r[3] == "0" or
                   (phase == "submitted_then_action" and r[2] == "0" and r[3] == "1025")) for r in items),
               "result errors/callbacks: " + phase)
        counts = (sum(r[3] == "0" for r in items), sum(r[3] == "1025" for r in items), sum(r[2] == "0" for r in items))
        expect([tuple(map(int, b[1:])) for b in batches if b[0] == phase] == [counts], "batch counts: " + phase)
    blocks = list(re.finditer(r"^(Direct|Indirect) leak of (\d+) byte\(s\) in (\d+) object\(s\) allocated from:", text, re.M))
    leaks = []
    for index, match in enumerate(blocks):
        end = blocks[index + 1].start() if index + 1 < len(blocks) else len(text)
        leaks.append({"kind": match[1], "bytes": int(match[2]), "objects": int(match[3]),
                      "positive_control": "edge_postjoin_113" in text[match.end():end]})
    expect(leaks == ([{"kind": "Direct", "bytes": 113, "objects": 1, "positive_control": True}] if lose else []),
           "unexpected leak blocks or missing positive control")
    summaries = re.findall(r"^SUMMARY: AddressSanitizer: (\d+) byte\(s\) leaked in (\d+) allocation\(s\)", text, re.M)
    expect(summaries == ([("113", "1")] if lose else []), "leak summary")
    return {"pass": not errors, "errors": errors, "leaks": leaks}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--server", required=True)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--database-root", type=Path,
                        help="New owned database directory (default: output/cluster); may be on tmpfs")
    parser.add_argument("--cxx", required=True)
    parser.add_argument("--runtime-library-dir", action="append", default=[], type=Path)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--symbolizer", help="llvm-symbolizer; otherwise discover next to cxx or on PATH")
    args = parser.parse_args()
    require(sys.platform.startswith("linux") and os.getuid() == os.geteuid() != 0,
            "Use an ordinary non-root Linux user")
    require(args.repetitions > 0, "--repetitions must be positive")
    manifest = args.manifest.resolve(strict=True)
    data, library, include, artifacts = manifest_inputs(manifest)
    manifest_sha = sha(manifest)
    source_sha = sha(PROBE)
    cxx, server, cli = map(executable, (args.cxx, args.server, args.cli))
    symbolizer = args.symbolizer or next((str(p) for p in
        (cxx.parent / "llvm-symbolizer", cxx.parent / "llvm-symbolizer-14") if p.is_file()), None)
    if not symbolizer:
        symbolizer = shutil.which("llvm-symbolizer") or shutil.which("llvm-symbolizer-14")
    require(symbolizer is not None, "Provide --symbolizer for exact positive-control stack validation")
    symbolizer = executable(symbolizer)
    runtime = [p.resolve(strict=True) for p in args.runtime_library_dir]
    require(all(p.is_dir() for p in runtime), "Runtime library paths must be directories")
    output = args.output.resolve()
    database_root = args.database_root.resolve() if args.database_root else output / "cluster"
    require(not output.exists(), "Output must be a new directory; previous evidence is never overwritten")
    output.mkdir(parents=True)
    save(output / "input-manifest.json", data)
    environment = clean_env(output / "tmp", [library.parent, *runtime], cxx)
    environment.update(ASAN_OPTIONS=ASAN, UBSAN_OPTIONS=UBSAN, LSAN_OPTIONS=LSAN,
                       ASAN_SYMBOLIZER_PATH=str(symbolizer))
    server_env = clean_env(output / "server-tmp", runtime)
    receipt = {"schema": 1, "scope": "healthy C API lifecycle and handle-release-before-stop; no network fault injection",
               "manifest": str(manifest), "manifest_sha256": manifest_sha, "library": data["library"],
               "headers": data["headers"], "probe_source": str(PROBE), "probe_source_sha256": source_sha,
               "runner_sha256": sha(Path(__file__)), "repetitions": args.repetitions,
               "database_root": str(database_root),
               "timeout_seconds": 90, "environment": environment, "server_environment": server_env,
               "tools": {name: {"path": str(path), "sha256": sha(path)} for name, path in
                         (("cxx", cxx), ("server", server), ("cli", cli), ("symbolizer", symbolizer))}}
    save(output / "run.json", receipt)
    rows = []
    fatal = None
    ownership = {}
    try:
        receipt["database_capacity_preflight"] = database_capacity(database_root)
        save(output / "run.json", receipt)
        require_database_capacity(receipt["database_capacity_preflight"])
        for name, tool in (("cxx", cxx), ("server", server), ("cli", cli), ("symbolizer", symbolizer)):
            result = run_logged([tool, "--version"], output / (name + "-version.log"),
                                clean_env(output / "version-tmp", runtime, cxx), output, 15)
            require(result["rc"] == 0, name + " version command failed")
        command = [cxx, "-std=c++20", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                   "-fno-omit-frame-pointer", "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
                   "-I" + str(include), PROBE, "-L" + str(library.parent), "-lfdb_c", "-lpthread", "-ldl",
                   "-o", output / "probe"]
        save(output / "compile-command.json", list(map(str, command)))
        build = run_logged(command, output / "compile.log", environment, output, 180)
        require(build["rc"] == 0, "Lifecycle probe compilation failed")
        receipt["probe_sha256"] = sha(output / "probe")
        save(output / "run.json", receipt)
        with owned_cluster(database_root, server, cli, server_env, ownership) as (cluster, process):
            receipt["database_capacity_startup"] = json.loads((database_root / "capacity.json").read_text())
            save(output / "run.json", receipt)
            for repetition, mode, arm in itertools.product(range(args.repetitions), MODES, ("free", "lose")):
                tag = f"{repetition}-{mode}-{arm}"
                require(process.poll() is None, "Owned server stopped unexpectedly")
                require(sha(library) == data["library"]["sha256"], "Client changed during acceptance")
                require(sha(output / "probe") == receipt["probe_sha256"], "Probe changed during acceptance")
                row = run_logged([output / "probe", mode, arm, cluster], output / (tag + ".log"),
                                 environment, output, 90)
                row.update(tag=tag, mode=mode, arm=arm, repetition=repetition,
                           library_sha256=sha(library), probe_sha256=receipt["probe_sha256"])
                row.update(validate_log(Path(row["log"]).read_text(errors="replace"), mode, arm, library, row["rc"]))
                if row["library_sha256"] != data["library"]["sha256"]:
                    row["errors"].append("client changed while process was running")
                    row["pass"] = False
                rows.append(row)
                with (output / "rows.jsonl").open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(row) + "\n")
                print(json.dumps({"tag": tag, "rc": row["rc"], "pass": row["pass"], "errors": row["errors"]}), flush=True)
        require(sha(manifest) == manifest_sha and sha(PROBE) == source_sha, "Manifest/probe source changed during acceptance")
        for path, entry in artifacts:
            require(sha(path) == entry["sha256"], "Artifact changed during acceptance: " + str(path))
    except BaseException as error:
        fatal = type(error).__name__ + ": " + str(error)
    finally:
        if ownership.get("root_created"):
            try:
                archived = preserve_database_evidence(database_root, output)
                save(output / "database-evidence.json", archived)
            except Exception as error:
                archive_error = type(error).__name__ + ": " + str(error)
                save(output / "database-evidence.json", {"source_root": str(database_root),
                                                         "error": archive_error})
                fatal = fatal or "Database evidence preservation failed: " + archive_error
        expected = {f"{rep}-{mode}-{arm}" for rep, mode, arm in
                    itertools.product(range(args.repetitions), MODES, ("free", "lose"))}
        observed = [row["tag"] for row in rows]
        accepted = (fatal is None and len(observed) == len(expected) and set(observed) == expected and
                    all(row["pass"] for row in rows))
        summary = {"accepted": accepted, "expected": len(expected), "observed": len(rows),
                   "passed": sum(row["pass"] for row in rows), "missing": sorted(expected - set(observed)),
                   "failed": [row["tag"] for row in rows if not row["pass"]], "fatal_error": fatal,
                   "database_root": str(database_root),
                   "library_sha256": data["library"]["sha256"], "run_sha256": sha(output / "run.json")}
        save(output / "summary.json", summary)
        inventory = {str(p.relative_to(output)): sha(p) for p in output.rglob("*")
                     if p.is_file() and p.suffix in EVIDENCE_SUFFIXES}
        if database_root != output and output not in database_root.parents:
            inventory.update({"database/" + str(p.relative_to(database_root)): sha(p)
                              for p in database_root.rglob("*")
                              if p.is_file() and p.suffix in EVIDENCE_SUFFIXES})
        save(output / "evidence-sha256.json", inventory)
        if accepted:
            save(output / "accepted.json", summary)
        print(json.dumps(summary), flush=True)
    return 0 if accepted else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print("test-fdb-client: " + str(error), file=sys.stderr)
        sys.exit(1)

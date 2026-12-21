#!/usr/bin/env python3
"""Build the locked FoundationDB client from an existing Linux source checkout.

This helper never clones sources or installs packages. CMake retains its normal
dependency resolution behavior and may download missing build dependencies.
The source checkout must be pristine or already contain exactly the full locked
patch. Existing compatible CMake/Ninja objects are retained for incremental use.
"""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid


ROOT = Path(__file__).resolve().parents[3]
LOCK = ROOT / "patches/foundationdb-7.3.77-client-shutdown.json"
COMMIT = "3ea44ce1d9003ad095e408039e1f755c319c4dfb"
FILES = {
    "fdbrpc/FlowTransport.actor.cpp",
    "fdbrpc/include/fdbrpc/FlowTransport.h",
    "fdbclient/NativeAPI.actor.cpp",
}
FIXED = {
    "CMAKE_BUILD_TYPE": "Release",
    "USE_LIBCXX": "OFF",
    "STATIC_LINK_LIBCXX": "OFF",
    "USE_JEMALLOC": "OFF",
    "USE_DTRACE": "OFF",
    "USE_WERROR": "OFF",
    "BUILD_PYTHON_BINDING": "OFF",
    "BUILD_JAVA_BINDING": "OFF",
    "BUILD_GO_BINDING": "OFF",
    "BUILD_DOCUMENTATION": "OFF",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def capture(argv, cwd=None):
    return subprocess.check_output(list(map(str, argv)), cwd=cwd)


def read_cache(build):
    path = build / "CMakeCache.txt"
    result = {}
    if path.exists():
        for line in path.read_text().splitlines():
            match = re.match(r"([^/#][^:]*):[^=]+=(.*)$", line)
            if match:
                result[match[1]] = match[2]
    return result


def definitions(arguments):
    result = {}
    for argument in arguments:
        match = re.fullmatch(r"-D([A-Za-z_][A-Za-z_0-9]*)(?::[A-Za-z_]+)?=(.*)", argument)
        require(match is not None, "Each --cmake-arg must be one -DNAME=VALUE definition")
        key, value = match.groups()
        require(key not in result, "Duplicate CMake definition: " + key)
        require(key not in FIXED, "The client recipe fixes CMake definition: " + key)
        require(key not in {"CMAKE_HOME_DIRECTORY", "CMAKE_CACHEFILE_DIR", "CMAKE_GENERATOR"},
                "Do not override source, build directory, or generator")
        result[key] = value
    return result


def compiler_path(value):
    found = shutil.which(value) if not Path(value).is_absolute() else value
    require(found is not None, "Compiler not found: " + value)
    return Path(found).resolve(strict=True)


def check_cache(build, source, extra):
    cache = read_cache(build)
    if cache:
        require("CMAKE_HOME_DIRECTORY" in cache and Path(cache["CMAKE_HOME_DIRECTORY"]).resolve() == source,
                "Existing CMake cache belongs to a different source directory")
        require(cache.get("CMAKE_GENERATOR") == "Ninja", "Existing build must use Ninja")
        for name in ("CMAKE_C_COMPILER", "CMAKE_CXX_COMPILER"):
            if name in extra:
                require(name in cache and compiler_path(extra[name]) == compiler_path(cache[name]),
                        "Explicit compiler conflicts with the existing cache: " + name)
    else:
        entries = list(build.iterdir())
        only_lock = (len(entries) == 1 and entries[0].name == ".fdb-client-build.lock"
                     and entries[0].is_file() and not entries[0].is_symlink())
        require(not entries or only_lock, "Nonempty build directory has no usable CMake cache")
    return cache


def load_lock():
    lock = json.loads(LOCK.read_text())
    require(lock.get("schema") == 1, "Unsupported dependency lock schema")
    require(lock.get("upstream", {}).get("version") == "7.3.77" and
            lock["upstream"].get("git_commit") == COMMIT, "Unexpected upstream source identity")
    require(set(lock.get("files", {})) == FILES, "Lock must describe exactly the three reviewed files")
    for values in lock["files"].values():
        for key in ("before_sha256", "after_sha256"):
            require(re.fullmatch(r"[0-9a-f]{64}", values.get(key, "")) is not None,
                    "Missing or invalid source file digest")
    patch = (LOCK.parent / lock["patch"]["path"]).resolve(strict=True)
    require(patch.parent == LOCK.parent.resolve(), "Patch must be next to the dependency lock")
    require(sha(patch) == lock["patch"]["sha256"], "Patch digest differs from the dependency lock")
    return lock, patch


def check_source(source, lock):
    top = Path(capture(["git", "rev-parse", "--show-toplevel"], source).decode().strip()).resolve()
    require(top == source, "--source must name the source checkout root")
    head = capture(["git", "rev-parse", "HEAD"], source).decode().strip()
    require(head == COMMIT, "Source HEAD differs from locked FoundationDB 7.3.77 commit")
    index_entries = capture(["git", "ls-files", "-v", "-z"], source).split(b"\0")
    require(all(not entry or (entry[:1] != b"S" and not entry[:1].islower())
                for entry in index_entries),
            "Source index must not hide changes with skip-worktree or assume-unchanged")
    require(not capture(["git", "diff", "--cached", "--name-only", "-z"], source),
            "Source has staged changes; use a dedicated checkout")
    require(not capture(["git", "ls-files", "--others", "--exclude-standard", "-z"], source),
            "Source has untracked files; use a dedicated checkout")
    changed = set(filter(None, capture(["git", "diff", "--name-only", "--no-renames",
                                      "--ignore-submodules=none", "-z", "HEAD"],
                                      source).decode().split("\0")))
    require(changed <= FILES, "Source contains changes outside the locked patch")
    require(not capture(["git", "diff", "--summary", "HEAD"], source),
            "Source contains file mode, rename, or other structural changes")
    states = []
    actual = {}
    for name, expected in lock["files"].items():
        original = capture(["git", "show", "HEAD:" + name], source)
        require(hashlib.sha256(original).hexdigest() == expected["before_sha256"],
                "Committed source digest differs from lock: " + name)
        path = source / name
        require(path.is_file() and not path.is_symlink(), "Source must be a regular file: " + name)
        actual[name] = sha(path)
        states.append("before" if actual[name] == expected["before_sha256"] else
                      "after" if actual[name] == expected["after_sha256"] else "unknown")
    require(len(set(states)) == 1 and states[0] in {"before", "after"},
            "Source must be entirely pristine or exactly match the full shutdown patch")
    require((states[0] == "before" and not changed) or (states[0] == "after" and changed == FILES),
            "Source changes do not match the locked patch")
    return states[0], actual


@contextmanager
def directory_lock(path):
    """Serialize this helper across build trees sharing a source or output.

    Linux flock supports directory descriptors, so the source stays pristine.
    Locks are advisory and nonblocking; external build tools must be idle.
    """
    import fcntl
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("Another client build is using directory: " + str(path)) from error
        yield
    finally:
        os.close(descriptor)


def copy_verified(source, destination):
    """Copy to a new immutable path and return its manifest identity."""
    require(source.is_file(), "Missing client artifact: " + str(source))
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as source_stream, destination.open("xb") as destination_stream:
        shutil.copyfileobj(source_stream, destination_stream)
    shutil.copystat(source, destination)
    digest = sha(destination)
    require(digest == sha(source), "Client copy verification failed: " + str(source))
    return {"path": str(destination), "sha256": digest, "bytes": destination.stat().st_size}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--parallel", type=int, default=2)
    parser.add_argument("--cmake-arg", action="append", default=[],
                        help="Repeat using --cmake-arg=-DNAME=VALUE for compiler/dependency settings")
    args = parser.parse_args()
    require(sys.platform.startswith("linux") and os.getuid() == os.geteuid() != 0,
            "Use an ordinary non-root Linux user")
    require(args.parallel > 0, "--parallel must be positive")
    source = args.source.resolve(strict=True)
    build, output = args.build.resolve(), args.output.resolve()
    require(source.is_dir(), "Source must be a directory")
    for path in (build, output):
        require(path != Path(path.anchor) and path != source and source not in path.parents
                and path not in source.parents, "Build/output must be outside the source tree")
    require(build != output and output not in build.parents and build not in output.parents,
            "Build and output must be separate, non-nested directories")
    extra = definitions(args.cmake_arg)
    lock_digest = sha(LOCK)
    lock, patch = load_lock()
    require(sha(LOCK) == lock_digest, "Dependency lock changed while being read")
    build.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=True)
    import fcntl
    with ExitStack() as stack:
        # Check all mutable state only after locking it. Different build trees
        # must not patch the same checkout or race the same output owner.
        for path in (source, build, output):
            stack.enter_context(directory_lock(path))
        # Retain the original file lock for compatibility with earlier helpers.
        guard = stack.enter_context((build / ".fdb-client-build.lock").open("a"))
        fcntl.flock(guard.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        state, _ = check_source(source, lock)
        initial_cache = check_cache(build, source, extra)
        identity = {"schema": 1, "source": str(source), "build": str(build), "lock_sha256": lock_digest}
        owner = output / "build-owner.json"
        if owner.exists():
            require(json.loads(owner.read_text()) == identity, "Output belongs to a different build or lock")
        else:
            require(not any(output.iterdir()), "Output must be empty or belong to this client build")
            temporary_owner = output / ("build-owner.json.tmp-" + uuid.uuid4().hex)
            temporary_owner.write_text(json.dumps(identity, indent=2) + "\n")
            temporary_owner.replace(owner)
        run_id = uuid.uuid4().hex
        log_path = output / ("build-" + run_id + ".log")
        commands = []

        def run(argv):
            argv = list(map(str, argv))
            commands.append(argv)
            print(json.dumps({"command": argv}), flush=True)
            with log_path.open("ab") as log:
                log.write((json.dumps(argv) + "\n").encode())
                subprocess.run(argv, cwd=build, stdout=log, stderr=subprocess.STDOUT, check=True)

        try:
            if state == "before":
                subprocess.run(["git", "apply", "--check", str(patch)], cwd=source, check=True)
                subprocess.run(["git", "apply", str(patch)], cwd=source, check=True)
            patched_state, file_hashes = check_source(source, lock)
            require(patched_state == "after", "Patched source verification failed")
            run(["cmake", "-S", source, "-B", build, "-G", "Ninja",
                 *["-D" + key + "=" + value for key, value in FIXED.items()], *args.cmake_arg])
            cache = check_cache(build, source, extra)
            require(all(cache.get(key) == value for key, value in FIXED.items()),
                    "Configured build does not preserve the required client recipe")
            run(["cmake", "--build", build, "--target", "fdb_c", "--parallel", str(args.parallel)])
            require(check_source(source, lock)[1] == file_hashes, "Source changed during the build")
            library = build / "lib/libfdb_c.so"
            require(library.is_file(), "Build did not produce lib/libfdb_c.so")
            dynamic = capture(["readelf", "-d", library]).decode()
            require("Shared library: [libstdc++.so.6]" in dynamic,
                    "Client does not depend on the shared C++ runtime")
            symbols = capture(["nm", "-D", "--defined-only", library]).decode()
            exports = sorted(line.split()[-1] for line in symbols.splitlines()
                             if line.split() and line.split()[-1].startswith("fdb_"))
            require({"fdb_run_network", "fdb_stop_network", "fdb_setup_network"} <= set(exports),
                    "Client is missing required C network symbols")
            # Each successful run has an immutable library path. The current
            # manifest is the only pointer replaced after all work succeeds.
            library_dir = output / run_id
            library_dir.mkdir()
            destination = library_dir / "libfdb_c.so"
            previous_path = output / "manifest.json"
            library_record = copy_verified(library, destination)
            include = library_dir / "include"
            headers = {}
            for name, root in (("fdb_c.h", source), ("fdb_c_types.h", source),
                               ("fdb_c_options.g.h", build), ("fdb_c_apiversion.g.h", build)):
                headers[name] = copy_verified(root / "bindings/c/foundationdb" / name,
                                              include / "foundationdb" / name)
            cache_copy = output / ("CMakeCache-" + run_id + ".txt")
            shutil.copy2(build / "CMakeCache.txt", cache_copy)
            tools = {}
            for name in ("CMAKE_C_COMPILER", "CMAKE_CXX_COMPILER", "CMAKE_MAKE_PROGRAM"):
                path = Path(cache[name]).resolve(strict=True)
                tools[name] = {"path": str(path), "sha256": sha(path),
                               "version": capture([path, "--version"]).decode(errors="replace")}
            tools["cmake"] = {"version": capture(["cmake", "--version"]).decode(errors="replace")}
            require(sha(LOCK) == identity["lock_sha256"] and sha(patch) == lock["patch"]["sha256"],
                    "Dependency lock or patch changed during the build")
            require(check_source(source, lock)[1] == file_hashes, "Source changed before publication")
            manifest = dict(identity, status="built", source_commit=COMMIT,
                            patch_sha256=sha(patch), source_files=file_hashes,
                            incremental_cache_present=bool(initial_cache), commands=commands,
                            cmake_cache={"path": str(cache_copy), "sha256": sha(cache_copy)}, recipe=FIXED,
                            tools=tools, log=str(log_path), log_sha256=sha(log_path),
                            library=library_record, include_directory=str(include), headers=headers,
                            dynamic_section=dynamic, exported_fdb_symbols=exports,
                            validation="Build and static ELF checks only; no runtime acceptance executed",
                            dependency_downloads="CMake may resolve/download build dependencies")
            for path in (output / ("manifest-" + run_id + ".json"), previous_path):
                temp = path.with_name(path.name + ".tmp-" + run_id)
                temp.write_text(json.dumps(manifest, indent=2) + "\n")
                temp.replace(path)
            print(json.dumps({"status": "built", "manifest": str(previous_path),
                              "library": str(destination),
                              "library_sha256": sha(destination)}), flush=True)
        except Exception as error:
            failure = dict(identity, status="failed", commands=commands, log=str(log_path), error=str(error))
            (output / ("failure-" + run_id + ".json")).write_text(json.dumps(failure, indent=2) + "\n")
            raise


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print("build-fdb-client: " + str(error), file=sys.stderr)
        sys.exit(1)

"""Execute native client commands on the provisioned Linux client, measuring its clock."""
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_request(root, case, item):
    name = item["label"]
    if not re.fullmatch(r"[a-z0-9-]+", name):
        raise ValueError("invalid log name")
    log = case / (name + ".log")
    error = case / (name + ".stderr")
    run_dir = Path(item["options"]["run_dir"])
    write_record = run_dir / "record.json"
    before = None
    if "expected_record_json_sha256" in item:
        if item["action"] != "query" or run_dir != case / "write":
            raise ValueError("journal precondition requires a query of this case's original write")
        before = sha(write_record)
        if before != item["expected_record_json_sha256"]:
            raise ValueError("write journal changed before native query")
    argv = [str(root / "bin/ec_file_cli"), "--cfg=" + str(root / "client/file-client.toml")]
    argv.extend("--config." + key + "=" + str(value) for key, value in item["options"].items())
    argv.append("mode4-" + item["action"])
    environment = dict(os.environ, LD_LIBRARY_PATH=str(root / "lib"))
    environment.pop("LD_PRELOAD", None)
    with log.open("xb") as out, error.open("xb") as err:
        start = time.monotonic_ns()
        proc = subprocess.run(argv, env=environment, stdout=out, stderr=err, timeout=900)
        end = time.monotonic_ns()
    records = []
    for line in log.read_bytes().splitlines():
        if line.lstrip().startswith(b"{"):
            records.append(json.loads(line))
    journal = run_dir / "record.data"
    return dict(label=name, action=item["action"], argv=argv, exit_code=proc.returncode,
                start_ns=start, end_ns=end, elapsed_ns=end-start, business=records,
                record_json_sha256_before=before, record_json_sha256=(
                    sha(write_record) if item["action"] in ("pwrite","query") and write_record.is_file() else None),
                record_data_sha256=sha(journal) if journal.is_file() else None,
                stdout_path=str(log), stderr_path=str(error), stdout_sha256=sha(log),
                stderr_sha256=sha(error))


def main():
    if sys.platform != "linux":
        raise ValueError("native case execution requires the provisioned Linux client")
    os.umask(0o077)
    root, case = map(Path, sys.argv[1:])
    if root.resolve() != root or case.resolve() != case or not case.is_relative_to(root / "cases"):
        raise ValueError("unexpected case root")
    lanes = json.load(sys.stdin)
    if not isinstance(lanes, list) or not 1 <= len(lanes) <= 2:
        raise ValueError("expected one command lane or a repair and a foreground lane")
    if any(not isinstance(lane, list) or not 1 <= len(lane) <= 32 for lane in lanes):
        raise ValueError("empty or oversized command lane")
    barrier = threading.Barrier(len(lanes))

    def run_lane(lane):
        barrier.wait(timeout=20)
        return [run_request(root, case, item) for item in lane]

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(lanes)) as executor:
        futures = [executor.submit(run_lane, lane) for lane in lanes]
        result = [item for f in futures for item in f.result()]
    print(json.dumps({"boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                      "clock": "client CLOCK_MONOTONIC; individual native CLI subprocess lifetime",
                      "commands": result}))


if __name__ == "__main__":
    main()

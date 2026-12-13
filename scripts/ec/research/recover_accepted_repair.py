"""Close one accepted queue entry against its original native journal."""
import argparse
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import time

if __package__:
    from .native_queue import _observed_repair, encode, is_stripe_policy, open_queue
else:
    from native_queue import _observed_repair, encode, is_stripe_policy, open_queue


def _unique(items):
    values = dict(items)
    if len(values) != len(items):
        raise ValueError("duplicate field in repair evidence")
    return values


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)


def native(args, run_dir, command, **options):
    flags = ["--config." + key + "=" + str(value) for key, value in options.items()]
    proc = subprocess.run([str(args.file_cli), "--cfg=" + str(args.client_config),
                           "--config.run_dir=" + run_dir, *flags, command], stdout=subprocess.PIPE)
    if proc.returncode:
        return None
    lines = [line for line in proc.stdout.splitlines() if line.lstrip().startswith(b"{")]
    if len(lines) != 1:
        raise ValueError("expected one JSON receipt from " + command)
    result = json.loads(lines[0], object_pairs_hook=_unique)
    if result.get("command") != command:
        raise ValueError("receipt belongs to a different native command")
    return result


class RequestStream:
    """Read the projected request array only after a terminal native observation.

    The producer takes LOCK_EX on the same inode before timestamping and
    appending, and flushes the array before unlock. Immutable replay is also
    supported. Keep all events from registration in the same monotonic epoch.
    """

    def __init__(self, queue, path):
        self.queue = queue
        self.path = path

    def receipt_time(self):
        with self.path.open("rb") as src:
            fcntl.flock(src, fcntl.LOCK_SH | fcntl.LOCK_NB)
            observed = time.monotonic_ns()
            self.events = json.load(src)
        return observed

    def arrivals(self, start, stop):
        if not isinstance(self.events, list):
            raise ValueError("expected a JSON array of projected requests")
        before, current = [], []
        previous = self.queue.config["start_ns"]
        for tick, path in self.events:
            if type(tick) is not int or tick < previous or not isinstance(path, list):
                raise ValueError("invalid or reordered request")
            previous = tick
            if tick < stop:
                (before if tick < start else current).append([tick, path])
        rows = self.queue.db.execute("SELECT arrivals FROM actions WHERE outcome IS NOT NULL ORDER BY ordinal")
        history = [event for row, in rows for event in json.loads(row)]
        if encode(history) != encode(before):
            raise ValueError("request stream changed before the confirmed boundary")
        return current


def recover(args):
    cfg = read_json(args.registration)
    if not args.database.is_file() or not is_stripe_policy(cfg):
        raise ValueError("expected an existing native stripe queue")
    with open_queue(args.database, cfg, create=False) as queue:
        def query(run):
            return native(args, run, "mode4-query-repair")

        planner = queue.restore()
        if args.file != planner.inflight:
            outcome = queue.db.execute("SELECT outcome FROM actions WHERE file=?", (args.file,)).fetchone()
            if outcome and outcome[0]:
                if outcome[0] in ("Published", "Aborted"):
                    state = queue.settle(args.file, query=query,
                                         close=lambda run: native(args, run, "mode4-close-repair-debt"))
                    if state != "settled":
                        return state
                return outcome[0]
            raise ValueError("selected file is not the in-flight entry")
        action, _ = queue.next_action()
        run_dir = cfg["jobs"][str(args.file)]["run_dir"]

        stream = RequestStream(queue, args.arrivals)
        if action == "query":
            current = query(run_dir)
            if current is None:
                return "unknown"
            if current.get("state") in ("Published", "Aborted"):
                state = _observed_repair(cfg["jobs"][str(args.file)], queue._saved_binding(args.file), current)
                if not current["all_cleanup_complete"]:
                    native(args, run_dir, "mode4-close-repair-debt")
                    current = query(run_dir)
                    if current is None:
                        return "unknown"
                    if (_observed_repair(cfg["jobs"][str(args.file)], queue._saved_binding(args.file), current)
                            != state or not current["all_cleanup_complete"]):
                        return "unknown"
                return queue.reconcile(lambda _: current, stream.receipt_time, stream.arrivals)
            if not args.current:
                raise ValueError("a new close decision needs the current pinned native export")
            status = queue.begin_accepted_close(lambda _: current,
                                                lambda *_: (read_json(args.original) if args.original else None,
                                                            read_json(args.current)))
            if status != "close-debt":
                return status
        elif action != "query-close":
            raise ValueError("selected repair has no durable native binding")
        status = queue.reconcile(query, stream.receipt_time, stream.arrivals)
        if status == "close-debt":
            native(args, run_dir, "mode4-close-repair-debt")
            # Even a missing reply can follow committed work. Query separately
            # with the same journal; a successful close response alone is insufficient.
            status = queue.reconcile(query, stream.receipt_time, stream.arrivals)
        return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--registration", required=True, type=Path, help="the original queue registration JSON")
    parser.add_argument("--file", required=True, type=int, help="the registered queue entry number")
    parser.add_argument("--arrivals", required=True, type=Path, help="durable JSON array of [monotonic_ns, path]")
    parser.add_argument("--file-cli", required=True, type=Path, help="native ec_file_cli executable")
    parser.add_argument("--client-config", required=True, type=Path, help="native file client configuration")
    parser.add_argument("--original", type=Path, help="original preparation export for older queue registrations")
    parser.add_argument("--current", type=Path, help="independent active allocation export after replacement")
    args = parser.parse_args()
    status = recover(args)
    print(json.dumps({"file": args.file, "status": status}))
    return 0 if status in ("Superseded", "Published", "unchanged") else 1


if __name__ == "__main__":
    sys.exit(main())

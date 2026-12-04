"""Single-host dispatch journal for a four-file repair plan on a local POSIX filesystem."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import sqlite3
from uuid import UUID

if __package__:
    from .timed_risk_planner import TimedRiskPlanner
else:
    from timed_risk_planner import TimedRiskPlanner


_OBJECT = ("cluster", "client_namespace", "inode_decimal", "incarnation", "session")
_GEOMETRY = ("stripe_decimal", "replacement_mask_decimal", "source_order", "strategy", "window", "delivery")


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _new_planner(cfg):
    return TimedRiskPlanner(cfg["reference"], {tuple(p): n for p, n in cfg["prior"]},
                            start_ns=cfg["start_ns"], scenarios=cfg["scenarios"],
                            repair_ns={int(k): v for k, v in cfg["repair_ns"].items()})


@contextmanager
def open_queue(database, config):
    """Hold the local dispatcher lock through dispatch, native query and checkpoint."""
    path = Path(database)
    body = encode(config)
    # Compare the normalized configuration on every restart, including candidate
    # IDs, SDK journal paths, placement, cost calibration and the monotonic epoch.
    normalized = json.loads(body)
    if normalized["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        raise ValueError("clock epoch changed; reconcile the domain before resuming")
    jobs = normalized["jobs"]
    if len(jobs) != 4 or {str(i) for i in normalized["reference"]} != set(jobs):
        raise ValueError("expected the four registered native jobs")
    for job in jobs.values():
        if (not Path(job["run_dir"]).is_absolute() or ".." in Path(job["run_dir"]).parts
                or set(job["expect"]) != set(_OBJECT + _GEOMETRY)):
            raise ValueError("incomplete journal or native binding")
    if len({str(Path(j["run_dir"])) for j in jobs.values()}) != len(jobs):
        raise ValueError("each repair needs an exclusive SDK journal")
    if len({tuple(j["expect"][k] for k in ("cluster","inode_decimal","incarnation")) for j in jobs.values()}) != len(jobs):
        raise ValueError("candidate files must be distinct")
    _new_planner(normalized)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = sqlite3.connect(path)
        try:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK (id=1), value TEXT NOT NULL)")
                db.execute("""CREATE TABLE IF NOT EXISTS actions (
                    file INTEGER PRIMARY KEY, ordinal INTEGER UNIQUE NOT NULL, operation TEXT, child TEXT,
                    outcome TEXT, observed_ns INTEGER, arrivals TEXT)""")
                db.execute("INSERT OR IGNORE INTO settings VALUES (1, ?)", (body,))
            if db.execute("SELECT value FROM settings WHERE id=1").fetchone()[0] != body:
                raise ValueError("dispatch configuration differs from its durable registration")
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            queue = NativeQueue(db, normalized)
            queue.restore()
            yield queue
        finally:
            db.close()
    finally:
        os.close(fd)


class NativeQueue:
    def __init__(self, db, config):
        self.db = db
        self.config = config

    def restore(self):
        planner = _new_planner(self.config)
        rows = self.db.execute("SELECT file, outcome, observed_ns, arrivals FROM actions ORDER BY ordinal")
        for file, outcome, now, arrivals in rows:
            if planner.decide(planner.boundary)["selected"] != file:
                raise ValueError("durable action disagrees with the registered policy")
            if outcome is not None:
                for ns, path in json.loads(arrivals):
                    planner.observe(ns, path)
                if outcome == "Published":
                    planner.complete(file, now)
                elif outcome == "Aborted":
                    planner.fail(file, now)
                else:
                    raise ValueError("unknown durable native outcome")
        return planner

    def next_action(self):
        """Only the first call for a new intent grants permission for a fresh native repair."""
        planner = self.restore()
        if planner.failed_file is not None:
            return ("aborted", planner.failed_file)
        if planner.inflight is not None:
            return ("query", planner.inflight)
        if len(planner.completed) == len(planner.reference):
            return ("finished", None)
        file = planner.decide(planner.boundary)["selected"]
        with self.db:
            self.db.execute("INSERT INTO actions(file,ordinal) VALUES (?,?)", (file,len(planner.completed)))
        return ("dispatch", file)

    def reconcile(self, query, clock, arrivals):
        """Read the original SDK journal through the native query and consume arrivals up to its receipt.

        query(run_dir) returns the JSON object emitted by mode4-query-repair.
        arrivals(begin,end) replays the dispatcher's durable input in [begin,end).
        An unavailable journal, an unconfirmed RPC or a planned repair remains in flight.
        """
        planner = self.restore()
        file = planner.inflight
        if file is None:
            raise ValueError("no dispatched repair to reconcile")
        job = self.config["jobs"][str(file)]
        result = query(job["run_dir"])
        if result is None:
            return "unknown"
        if (type(result.get("schema")) is not int or result["schema"] != 1
                or result.get("command") != "mode4-query-repair"):
            raise ValueError("expected a version-1 native repair query")
        if ("failure" not in result or result["failure"] is not None
                or result.get("observed") is not True or result.get("revalidated") is not True):
            return "unknown"
        if any(encode(result.get(k)) != encode(v) for k,v in job["expect"].items()):
            raise ValueError("native observation does not match the dispatched file or repair geometry")
        operation, child = (str(UUID(result[k])) for k in ("operation", "child"))
        if child == operation or not UUID(child).int or not UUID(operation).int:
            raise ValueError("invalid native operation identity")
        saved = self.db.execute("SELECT operation,child FROM actions WHERE file=?", (file,)).fetchone()
        if saved != (None,None) and saved != (operation,child):
            raise ValueError("native operation identity changed")
        state = result["state"]
        if state not in ("Published","Aborted","Planned") or result.get("published") is not (state == "Published"):
            raise ValueError("inconsistent native repair state")
        with self.db:
            self.db.execute("UPDATE actions SET operation=?,child=? WHERE file=?", (operation,child,file))
            if state != "Planned":
                now = clock()
                events = list(arrivals(planner.boundary, now))
                for ns, path in events:
                    planner.observe(ns, path)
                if state == "Published":
                    planner.complete(file,now)
                else:
                    planner.fail(file,now)
                self.db.execute("UPDATE actions SET outcome=?,observed_ns=?,arrivals=? WHERE file=?",
                                (state,now,encode(events),file))
        return state

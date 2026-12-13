"""Serialize native repair submissions and checkpoint verified observations on one POSIX host."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import sqlite3
from uuid import RFC_4122, UUID

if __package__:
    from .adaptive_stripes import AdaptiveStripePlanner, WeightedStripePlanner
    from .stripe_planner import StripePlanner
    from .timed_risk_planner import TimedRiskPlanner
else:
    from adaptive_stripes import AdaptiveStripePlanner, WeightedStripePlanner
    from stripe_planner import StripePlanner
    from timed_risk_planner import TimedRiskPlanner


_OBJECT = ("cluster", "client_namespace", "inode_decimal", "incarnation", "session")
_GEOMETRY = ("stripe_decimal", "replacement_mask_decimal", "source_order", "strategy", "window", "delivery")
_IDS = ("operation", "child", "plan", "source_pin")
_ROOT = ("captured_root", "captured_sequence_decimal", "captured_epoch_decimal")
_SOURCE = ("revision_decimal", "generation_decimal", "content_sha256", "endpoint_set_sha256")
_STRIPES = "bounded-stripes-v1"
_WEIGHTED = "weighted-stripes-v1"
_ADAPTIVE = "adaptive-stripes-v2"


def is_stripe_policy(cfg):
    return cfg.get("policy") in (_STRIPES, _WEIGHTED, _ADAPTIVE)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _validate_run_dir(value):
    # Check the raw POSIX basename. Path would silently strip a trailing slash or "/.".
    if (not isinstance(value, str) or "\0" in value or not os.path.isabs(value)
            or ".." in Path(value).parts or os.path.basename(value) in ("", ".")):
        raise ValueError("expected an explicit absolute repair journal directory")
    name = os.path.basename(value)
    prefix = ".pending-repair-"
    if name.startswith(prefix):
        suffix = name[len(prefix):]
        try:
            token = UUID(suffix)
        except ValueError:
            return
        # Match EcTreeRepairJournal::validatePath before reserving a job or replaying it.
        if token.variant == RFC_4122 and token.version == 4 and str(token) == suffix:
            raise ValueError("repair run name is reserved for unpublished journals")


def _new_planner(cfg):
    if cfg.get("policy") == _ADAPTIVE:
        return AdaptiveStripePlanner(cfg)
    if cfg.get("policy") == _WEIGHTED:
        return WeightedStripePlanner(cfg)
    if cfg.get("policy") == _STRIPES:
        return StripePlanner(cfg)
    prior = {tuple(p): n for p, n in cfg["prior"]}
    if len(prior) != len(cfg["prior"]):
        raise ValueError("duplicate historical path in durable registration")
    if set(cfg["repair_ns"]) != {str(f) for f in cfg["reference"]}:
        raise ValueError("expected one canonical duration key per registered file")
    return TimedRiskPlanner(cfg["reference"], prior,
                            start_ns=cfg["start_ns"], scenarios=cfg["scenarios"],
                            repair_ns={int(k): v for k, v in cfg["repair_ns"].items()})


@contextmanager
def open_queue(database, config, *, create=True, cleanup_only=False):
    """Hold the dispatcher lock through native query and checkpoint.

    Only terminal receipts can be settled from a previous boot. Such a view
    cannot reserve actions, consume arrivals or resume an outstanding repair.
    """
    path = Path(database)
    body = encode(config)
    # Compare the normalized configuration on every restart, including candidate
    # IDs, SDK journal paths, placement, cost calibration and the monotonic epoch.
    normalized = json.loads(body)
    if cleanup_only and (create or not is_stripe_policy(normalized)):
        raise ValueError("cleanup requires an existing stripe registration")
    if normalized["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip() and not cleanup_only:
        raise ValueError("clock epoch changed; reconcile the domain before resuming")
    jobs = normalized["jobs"]
    stripe_policy = is_stripe_policy(normalized)
    if "policy" in normalized and not stripe_policy:
        raise ValueError("unknown registered dispatch policy")
    if (not stripe_policy and len(jobs) != 4) or {str(i) for i in normalized["reference"]} != set(jobs):
        raise ValueError("registered candidate identifiers do not match the policy")
    for job in jobs.values():
        _validate_run_dir(job["run_dir"])
        expected = job["expect"]
        if (not isinstance(expected, dict) or set(expected) - {"repair_layout"} != set(_OBJECT + _GEOMETRY)
                or expected.get("repair_layout", "full") not in ("full", "shared")):
            raise ValueError("incomplete journal or native binding")
        if "repair_layout" in expected:
            strategy = expected["strategy"]
            deliveries = ("return", "direct") if strategy == "helper" else ("return",)
            if strategy not in ("central", "pipeline", "helper") or expected["delivery"] not in deliveries:
                raise ValueError("invalid delivery for the registered file repair strategy")
    if len({str(Path(j["run_dir"])) for j in jobs.values()}) != len(jobs):
        raise ValueError("each repair needs an exclusive SDK journal")
    key = ("cluster", "inode_decimal", "incarnation")
    if stripe_policy:
        key += ("stripe_decimal",)
        for job in jobs.values():
            for attr in ("inode_decimal", "stripe_decimal"):
                _uint64(job["expect"][attr])
            _validate_source(job.get("source"))
    if len({tuple(j["expect"][k] for k in key) for j in jobs.values()}) != len(jobs):
        raise ValueError("duplicate native repair target")
    _new_planner(normalized)
    fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | (os.O_CREAT if create else 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = sqlite3.connect(path)
        try:
            db.execute("PRAGMA synchronous=FULL")
            if not create and not db.execute("SELECT 1 FROM settings WHERE id=1").fetchone():
                raise ValueError("missing durable queue registration")
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK (id=1), value TEXT NOT NULL)")
                db.execute("""CREATE TABLE IF NOT EXISTS actions (
                    file INTEGER PRIMARY KEY, ordinal INTEGER UNIQUE NOT NULL, operation TEXT, child TEXT,
                    outcome TEXT, observed_ns INTEGER, arrivals TEXT)""")
                if stripe_policy:
                    db.execute("""CREATE TABLE IF NOT EXISTS stripe_inputs (
                        file INTEGER PRIMARY KEY, operation TEXT UNIQUE NOT NULL, binding TEXT NOT NULL)""")
                    db.execute("""CREATE TABLE IF NOT EXISTS supersessions (
                        file INTEGER PRIMARY KEY, evidence TEXT NOT NULL)""")
                    db.execute("""CREATE TABLE IF NOT EXISTS accepted_closures (
                        file INTEGER PRIMARY KEY, witness TEXT NOT NULL, terminal TEXT)""")
                    db.execute("""CREATE TABLE IF NOT EXISTS stripe_settlements (
                        file INTEGER PRIMARY KEY, terminal TEXT NOT NULL)""")
                if db.execute("SELECT 1 FROM settings WHERE id=1").fetchone() is None:
                    if db.execute("SELECT 1 FROM actions LIMIT 1").fetchone():
                        raise ValueError("dispatch history has lost its registration")
                    db.execute("INSERT INTO settings VALUES (1, ?)", (body,))
            if db.execute("SELECT value FROM settings WHERE id=1").fetchone()[0] != body:
                raise ValueError("dispatch configuration differs from its durable registration")
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            queue = NativeQueue(db, normalized, cleanup_only=cleanup_only)
            queue.restore()
            yield queue
        finally:
            db.close()
    finally:
        os.close(fd)


def _uint64(value):
    if (type(value) is not str or not 1 <= len(value) <= 20 or not value.isascii()
            or not value.isdecimal() or str(int(value)) != value or int(value) >= 1 << 64):
        raise ValueError("expected canonical unsigned 64-bit decimal")


def _check_geometry(job, result):
    expected = job["expect"]
    # Original registrations and CLI receipts predate layout selection. Their
    # default full allocation cannot establish that a shared repair ran.
    if (result.get("repair_layout", "full") != expected.get("repair_layout", "full")
            or any(encode(result.get(k)) != encode(v) for k, v in expected.items() if k != "repair_layout")):
        raise ValueError("native observation does not match the dispatched object or stripe geometry")


def _binding(job, result):
    _check_geometry(job, result)
    return _binding_fields(result)


def _operation_pair(operation, child):
    if not isinstance(operation, str) or not isinstance(child, str):
        raise ValueError("expected two native operation identifiers")
    operation, child = UUID(operation), UUID(child)
    if operation == child or not operation.int or not child.int:
        raise ValueError("invalid native operation identity")
    return str(operation), str(child)


def _binding_fields(result):
    binding = {k: result.get(k) for k in _IDS + _ROOT}
    for key in _IDS + ("captured_root",):
        value = binding[key]
        if type(value) is not str or str(UUID(value)) != value or not UUID(value).int:
            raise ValueError("invalid native identity in " + key)
    if len({binding[k] for k in _IDS}) != len(_IDS):
        raise ValueError("native repair identifiers must be distinct")
    for key in _ROOT[1:]:
        _uint64(binding[key])
    return binding


def _validate_source(source):
    if not isinstance(source, dict) or set(source) != set(_SOURCE):
        raise ValueError("incomplete source stripe identity")
    for key in _SOURCE[:2]:
        _uint64(source[key])
    for key in _SOURCE[2:]:
        digest = source[key]
        if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("expected a SHA-256 digest from the native allocation export")


def validate_dispatch_geometry(job):
    """Reject invalid command inputs before replaying Open or creating an SDK journal.

    A remote controller can register the geometry without a local allocation
    file. The dispatching process must also check that file before preparation.
    """
    expected = job["expect"]
    raw = expected["replacement_mask_decimal"]
    _uint64(raw)
    mask = int(raw)
    order = expected["source_order"]
    strategy, delivery = expected["strategy"], expected["delivery"]
    if (not 0 < mask < 1 << 12 or mask.bit_count() > 2
            or not isinstance(order, list) or len(order) != 10
            or any(type(i) is not int or i not in range(12) or mask & (1 << i) for i in order)
            or len(set(order)) != 10 or type(expected["window"]) is not int or expected["window"] not in range(1, 5)
            or strategy not in ("central", "pipeline", "helper")
            or delivery not in (("return", "direct") if strategy == "helper" else ("return",))):
        raise ValueError("invalid native dispatch geometry")


def validate_dispatch_source(job, table):
    if (not isinstance(table, dict) or table.get("metadata_observation_only") is not True
            or table.get("gc_authorized") is not False or table.get("network_io_performed", False) is not False):
        raise ValueError("expected a native read allocation export")
    _verify_source(job, _export_root(table), table)
    _allocations(job, job["source"], table)


def _snapshot_source(job, binding, manifest):
    """Join the pinned allocation export to the SDK journal at the same immutable tree root."""
    expected = job["expect"]
    if (type(manifest) is not dict or type(manifest.get("schema")) is not int or manifest["schema"] != 1
            or manifest.get("kind") != "ec_tree_read_allocations" or manifest.get("scope") != "captured_read_snapshot"
            or manifest.get("cluster") != expected["cluster"] or manifest.get("session") != expected["session"]
            or manifest.get("owner", {}).get("client_namespace") != expected["client_namespace"]
            or manifest.get("object") != {k: expected[k] for k in ("inode_decimal", "incarnation")}
            or manifest.get("journal", {}).get("snapshot_state") != "active"):
        raise ValueError("expected the active read snapshot from the registered native session")
    root = manifest.get("root", {})
    if [root.get(k) for k in ("node", "sequence_decimal", "epoch_decimal")] != [binding[k] for k in _ROOT]:
        raise ValueError("allocation snapshot and repair journal name different file roots")
    stripe = expected["stripe_decimal"]
    slots = [s for s in manifest.get("slots", []) if s.get("stripe_decimal") == stripe]
    rows = [r for r in manifest.get("revisions", []) if r.get("stripe_decimal") == stripe]
    if (len(slots) != 1 or slots[0].get("kind") != "data"
            or len(rows) != 1 or slots[0].get("revision_decimal") != rows[0].get("revision_decimal")):
        raise ValueError("missing or inconsistent native source stripe")
    source = {k: rows[0].get(k) for k in _SOURCE}
    _validate_source(source)
    return source


def _unused_repair(result, *, query=True, complete=False):
    """An unobserved repair cannot have transferred data or started cleanup.

    Historical receipts omit some progress fields. When present, each must
    explicitly be false. Current dispatch and replacement proofs require all
    remote fields even if the SDK predates the local transfer observation.
    """
    remote = ("output_closing", "output_drained", "source_released", "all_cleanup_complete")
    return (isinstance(result, dict) and type(result.get("schema")) is int and result["schema"] == 1
            and result.get("command") == ("mode4-query-repair" if query else "mode4-prepare-repair")
            and result.get("state") == "Missing" and result.get("revalidated") is query
            and result.get("observed") is False and result.get("published") is False
            and "failure" in result and result["failure"] is None
            and result.get("journal_data_complete", False) is False
            and all(result.get(k, None if complete else False) is False for k in remote))


def _verify_supersession(job, evidence):
    if isinstance(evidence, dict):
        if (set(evidence) != {"missing", "original", "current"} or not _reservation_changed(job, **evidence)):
            raise ValueError("the unused journal does not establish a superseded revision")
        return
    # Historical reservations stored just the query and revision metadata.
    if not isinstance(evidence, (tuple, list)) or len(evidence) != 2:
        raise ValueError("expected a native Missing query and a pinned allocation snapshot")
    result, snapshot = evidence
    if not _unused_repair(result):
        raise ValueError("only a revalidated Missing operation can retire an unbound reservation")
    current = _snapshot_source(job, _binding(job, result), snapshot)
    old = job["source"]
    if (int(current["revision_decimal"]) <= int(old["revision_decimal"])
            or int(current["generation_decimal"]) < int(old["generation_decimal"])
            or (current["generation_decimal"] == old["generation_decimal"]
                and current["content_sha256"] != old["content_sha256"])):
        raise ValueError("expected a newer, consistent revision of the same source stripe")


def _verify_source(job, binding, manifest):
    if _snapshot_source(job, binding, manifest) != job["source"]:
        raise ValueError("registered source stripe revision or allocation set changed")


def _selected_source(manifest, stripe):
    """Keep the evidence for one registration without copying unrelated stripe metadata."""
    keys = ("schema", "kind", "scope", "cluster", "session", "object", "owner", "journal", "birth",
            "range", "shard_bytes", "root")
    return {**{k: manifest[k] for k in keys},
            **{k: [row for row in manifest[k] if row["stripe_decimal"] == stripe] for k in ("slots", "revisions")}}


def _check_progress(result, *, require_flags):
    # The early observation API recorded publication with just the drain
    # flag. Never infer a settlement from such a partial receipt.
    state = result["state"]
    flags = ("output_drained", "source_released", "all_cleanup_complete")
    closing = result.get("output_closing", False)
    drained, released, complete = (result.get(k, False) for k in flags)
    if (any(type(v) is not bool for v in (drained, released, complete, closing,
                                         result.get("journal_data_complete", False)))
            or (require_flags and any(k not in result for k in flags))
            or ("all_cleanup_complete" in result and complete != (drained and released))
            or (released and (not drained or closing or state == "Planned"))
            or (closing and state == "Published")):
        raise ValueError("inconsistent native repair terminal or cleanup evidence")


def _observed_repair(job, binding, result):
    if (not isinstance(result, dict) or type(result.get("schema")) is not int or result["schema"] != 1
            or result.get("command") != "mode4-query-repair" or result.get("revalidated") is not True
            or "failure" not in result or result["failure"] is not None or result.get("observed") is not True
            or _binding(job, result) != binding):
        raise ValueError("expected an independently revalidated query of the original repair")
    state = result.get("state")
    if state not in ("Planned", "Published", "Aborted") or result.get("published") is not (state == "Published"):
        raise ValueError("inconsistent native repair terminal or cleanup evidence")
    _check_progress(result, require_flags=True)
    return state


def _cleanup_observation(job, binding, result, *, planned=None):
    """Require a reachable phase before authorizing, replaying or settling a close."""
    state = _observed_repair(job, binding, result)
    drained = result["output_drained"]
    closing = result.get("output_closing", False)
    # Old observations may leave the dispatcher waiting for a better query.
    # Neither case can authorize a close. A drained candidate stays Closing
    # until its publication or abort is committed.
    if ((state == "Published" and not drained)
            or (state == "Planned" and drained and not closing)):
        raise ValueError("unreachable native repair phase for cleanup")
    # The durable authorization is an earlier Planned query of this same
    # operation. A terminal output can clear Closing while retaining Drained.
    if planned is not None and (
            (planned["output_drained"] and not drained)
            or (planned.get("output_closing") and not (closing or drained))
            or (planned.get("journal_data_complete") and result.get("journal_data_complete") is False)):
        raise ValueError("native cleanup progress regressed since the close decision")
    return state


def _uuid(value):
    if type(value) is not str or str(UUID(value)) != value or not UUID(value).int:
        raise ValueError("expected a nonzero canonical UUID")
    return value


def _allocations(job, source, table):
    """Validate the full export before using its identities for dispatch or cleanup."""
    stripe = job["expect"]["stripe_decimal"]
    _uuid(table.get("birth"))
    _uuid(table.get("range"))
    _uuid(table.get("session"))
    _uuid(table["object"].get("incarnation"))
    _uuid(table["owner"].get("client_namespace"))
    uid = table["owner"].get("uid_decimal")
    _uint64(uid)
    if int(uid) >= 1 << 32:
        raise ValueError("owner UID exceeds the native field width")
    shard_bytes = table.get("shard_bytes")
    # EcCodec::kMaxShardBytes; FILE uses ten data shards per stripe.
    if type(shard_bytes) is not int or not 1 <= shard_bytes <= 1 << 20:
        raise ValueError("invalid native shard size")
    visible = table["root"].get("visible_length_decimal")
    _uint64(visible)
    available = int(visible) - int(stripe) * 10 * shard_bytes
    if available <= 0:
        raise ValueError("the selected data stripe starts beyond the visible file")
    if ("0" in (table["root"]["epoch_decimal"], table["root"]["sequence_decimal"],
                source["revision_decimal"], source["generation_decimal"])
            or source["content_sha256"] == "0" * 64):
        raise ValueError("invalid data revision in the captured tree root")
    row, = (r for r in table["revisions"] if r["stripe_decimal"] == stripe)
    if "logical_length_decimal" in row:
        length = row["logical_length_decimal"]
        _uint64(length)
        if not 0 < int(length) <= min(available, 10 * shard_bytes):
            raise ValueError("source revision exceeds its visible extent")
    if not isinstance(row.get("allocations"), list):
        raise ValueError("expected the allocation array for the selected stripe")
    identities = {}
    for item in row["allocations"]:
        if not isinstance(item, dict):
            raise ValueError("expected a native allocation identity")
        index = item.get("shard")
        if (type(index) is not int or index not in range(12) or index in identities
                or type(item.get("version")) is not int or item["version"] != 1
                or item.get("object") != job["expect"]["incarnation"] or item.get("stripe_decimal") != stripe
                or item.get("generation_decimal") != source["generation_decimal"]):
            raise ValueError("allocation identity differs from the selected data stripe")
        identities[index] = _uuid(item.get("allocation"))
    if len(identities) != 12 or len(set(identities.values())) != 12:
        raise ValueError("expected twelve distinct source allocations")
    return identities


def _source_replaced(job, binding, witness):
    planned, original, current = witness
    if _cleanup_observation(job, binding, planned) != "Planned":
        raise ValueError("cleanup requires an accepted, unfinished repair")
    return _revision_changed(job, binding, original, current)


def _export_root(table):
    root = table["root"]
    _uuid(root["node"])
    _uint64(root["sequence_decimal"])
    _uint64(root["epoch_decimal"])
    return dict(zip(_ROOT, (root["node"], root["sequence_decimal"], root["epoch_decimal"])))


def _reservation_changed(job, missing, original, current):
    if not _unused_repair(missing, complete=True):
        raise ValueError("expected an unused, revalidated repair journal")
    if any(m.get("metadata_observation_only") is not True or m.get("gc_authorized") is not False
           for m in (original, current)):
        raise ValueError("expected two native read allocation exports")
    # The unused journal captured the later root. For an accepted repair it is
    # the earlier root that is bound to the operation instead.
    _snapshot_source(job, _binding(job, missing), current)
    return _revision_changed(job, _export_root(original), original, current)


def _revision_changed(job, binding, original, current):
    _verify_source(job, binding, original)
    old = job["source"]
    prior_ids = _allocations(job, old, original)
    root = current["root"]
    observed = _snapshot_source(job, _export_root(current), current)
    new_ids = _allocations(job, observed, current)
    if (original["range"] == current["range"] or original["birth"] != current["birth"]
            or current["shard_bytes"] != original["shard_bytes"]
            or current["owner"] != original["owner"]
            or current["root"]["visible_length_decimal"] != original["root"]["visible_length_decimal"]
            or root["epoch_decimal"] != binding["captured_epoch_decimal"]
            or int(root["sequence_decimal"]) < int(binding["captured_sequence_decimal"])
            or (root["node"] == binding["captured_root"]) !=
               (root["sequence_decimal"] == binding["captured_sequence_decimal"])):
        raise ValueError("range identity, file length, structural epoch or root sequence changed inconsistently")
    if observed == old and prior_ids == new_ids:
        return False
    # A repair can change placement at the same content generation. A newer
    # generation gets fresh fragment identities, even for identical bytes.
    different_generation = int(observed["generation_decimal"]) > int(old["generation_decimal"])
    if (root["node"] == binding["captured_root"] or int(observed["revision_decimal"]) <= int(old["revision_decimal"])
            or int(observed["generation_decimal"]) < int(old["generation_decimal"]) or prior_ids == new_ids
            or any(value in prior_ids.values() and (different_generation or value != prior_ids[k])
                   for k, value in new_ids.items())
            or (not different_generation and observed["content_sha256"] != old["content_sha256"])):
        raise ValueError("snapshot does not establish replacement of the registered immutable source")
    return True


class NativeQueue:
    def __init__(self, db, config, *, cleanup_only=False):
        self.db = db
        self.config = config
        self._cleanup_only = cleanup_only

    def _require_live_epoch(self):
        if self._cleanup_only:
            raise ValueError("cleanup-only view cannot advance a dispatch epoch")

    def restore(self):
        planner = _new_planner(self.config)
        stripes = is_stripe_policy(self.config)
        if stripes:
            orphan = self.db.execute("""SELECT file FROM (
                SELECT file FROM stripe_inputs UNION SELECT file FROM supersessions UNION SELECT file FROM accepted_closures
                UNION SELECT file FROM stripe_settlements
            ) EXCEPT SELECT file FROM actions LIMIT 1""").fetchone()
            if orphan:
                raise ValueError("stripe evidence has no durable reservation")
        rows = self.db.execute("SELECT ordinal,file,outcome,observed_ns,arrivals,operation,child FROM actions ORDER BY ordinal")
        for index, (ordinal, file, outcome, now, arrivals, operation, child) in enumerate(rows):
            if ordinal != index or (outcome is None) != (now is None) or (outcome is None) != (arrivals is None):
                raise ValueError("inconsistent durable action sequence or observation")
            if stripes:
                saved, prepared_source = self._saved_input(file)
                if saved is None:
                    if operation is not None or child is not None or outcome in ("Published", "Aborted"):
                        raise ValueError("invalid retirement or missing durable repair binding")
                elif (operation, child) != (saved["operation"], saved["child"]):
                    raise ValueError("durable operation differs from the prepared repair")
                proof = self.db.execute("SELECT evidence FROM supersessions WHERE file=?", (file,)).fetchone()
                closure = self.db.execute("SELECT witness,terminal FROM accepted_closures WHERE file=?", (file,)).fetchone()
                settled = self.db.execute("SELECT terminal FROM stripe_settlements WHERE file=?", (file,)).fetchone()
                if settled:
                    terminal = json.loads(settled[0])
                    if (closure or proof or saved is None or outcome not in ("Published", "Aborted")
                            or _cleanup_observation(self.config["jobs"][str(file)], saved, terminal) != outcome
                            or not terminal["all_cleanup_complete"]):
                        raise ValueError("invalid durable stripe settlement")
                if closure:
                    job = self.config["jobs"][str(file)]
                    witness = json.loads(closure[0])
                    if (saved is None or proof or not _source_replaced(job, saved, witness)
                            or (prepared_source is not None and witness[1] != prepared_source)
                            or (outcome is None) != (closure[1] is None)):
                        raise ValueError("invalid durable close intent or terminal observation")
                    if closure[1] is not None:
                        terminal = json.loads(closure[1])
                        state = _cleanup_observation(job, saved, terminal, planned=witness[0])
                        if (not terminal["all_cleanup_complete"] or
                                (state, outcome) not in (("Aborted", "Superseded"), ("Published", "Published"))):
                            raise ValueError("durable decision differs from the terminal repair query")
                elif (outcome == "Superseded") != (proof is not None):
                    raise ValueError("invalid retirement evidence for durable outcome")
            elif outcome is not None or (operation, child) != (None, None):
                # A reservation can be unbound. Every observed four-file repair,
                # including Planned, persists both UUIDs in canonical form.
                if _operation_pair(operation, child) != (operation, child):
                    raise ValueError("noncanonical durable native operation identity")
            if planner.decide(planner.boundary)["selected"] != file:
                raise ValueError("durable action disagrees with the registered policy")
            if outcome is not None:
                for ns, path in json.loads(arrivals):
                    planner.observe(ns, path)
                if outcome == "Published":
                    planner.complete(file, now)
                elif outcome == "Aborted":
                    planner.fail(file, now)
                elif outcome == "Superseded" and stripes:
                    if not closure:
                        if saved is not None:
                            raise ValueError("invalid retirement of an unbound repair")
                        _verify_supersession(self.config["jobs"][str(file)], json.loads(proof[0]))
                    planner.supersede(file, now)
                else:
                    raise ValueError("unknown durable native outcome")
        return planner

    def next_action(self, prepare=None, recover_prepared=None):
        """Reserve before preparing. Stripe dispatch grants permission to resume only the bound SDK run.

        prepare(candidate, job) returns (native preparation, pinned allocation export)
        at the same file root, without submitting a repair.
        After interruption, recover_prepared can query the original directory or prepare it
        if never created. A terminal or Planned operation cannot be adopted retroactively.
        """
        self._require_live_epoch()
        planner = self.restore()
        if planner.failed_file is not None:
            return ("aborted", planner.failed_file)
        stripes = is_stripe_policy(self.config)
        file = planner.inflight
        if file is not None:
            if stripes and self._closing(file):
                return ("query-close", file)
            if not stripes or self._saved_binding(file) is not None:
                return ("query", file)
            if recover_prepared is None:
                return ("unbound", file)
            return self._prepare(file, recover_prepared, recovering=True)
        retired = len(planner.superseded) if stripes else 0
        resolved = len(planner.completed) + retired
        if resolved == len(planner.reference):
            return ("finished-with-superseded" if retired else "finished", None)
        if stripes and prepare is None:
            raise ValueError("a new stripe needs a native journal preparation callback")
        file = planner.decide(planner.boundary)["selected"]
        with self.db:
            self.db.execute("INSERT INTO actions(file,ordinal) VALUES (?,?)", (file, resolved))
        return self._prepare(file, prepare, recovering=False) if stripes else ("dispatch", file)

    def drive_once(self, *, prepare, recover_prepared, query, resume, clock, arrivals):
        """Run at most one transfer on the durable stripe selected by this queue.

        Both preparation callbacks supply an active full allocation export.
        query and resume operate on the original SDK journal, exclusively owned
        by this dispatcher. An ambiguous resume is followed by a fresh query.
        Close intents, stale reservations and cleanup are handled separately.
        """
        if not is_stripe_policy(self.config):
            raise ValueError("automatic dispatch requires a registered stripe policy")
        action, file = self.next_action(prepare, recover_prepared)
        if action not in ("dispatch", "query"):
            return action, file
        job = self.config["jobs"][str(file)]
        binding, source = self._saved_input(file)
        if source is None:
            raise ValueError("automatic dispatch requires the full preparation export")

        def observe():
            record = query(job["run_dir"])
            if record is not None and record.get("failure") is None and record.get("revalidated") is True:
                if record.get("state") == "Missing":
                    if not _unused_repair(record, complete=True):
                        raise ValueError("inconsistent unused native journal")
                else:
                    if "output_closing" not in record:
                        raise ValueError("missing native output closure state")
                    _observed_repair(job, binding, record)
            state = self.reconcile(lambda _: record, clock, arrivals)
            return state, record

        state, evidence = observe()
        # Closing and Drained can both precede publication. With the original
        # SDK transfer durable, resume rechecks Meta and skips data transfer.
        # An accepted cancellation takes precedence, even during this window.
        retry = state == "Missing"
        if state == "Planned":
            if evidence["output_closing"]:
                retry = evidence.get("journal_data_complete") is True
            else:
                retry = not evidence["output_drained"]
        if retry:
            if self._closing(file) or self._saved_binding(file) != binding:
                raise ValueError("repair decision changed during dispatch")
            # Never use the command's exit status or its reply as publication evidence.
            resume(job["run_dir"])
            state, _ = observe()
        return state, file

    def pending_cleanup(self):
        """List terminal SDK runs without durable cleanup evidence, including older registrations."""
        if not is_stripe_policy(self.config):
            raise ValueError("expected a stripe policy")
        self.restore()
        return [file for file, in self.db.execute("""
            SELECT a.file FROM actions a
            LEFT JOIN stripe_settlements s ON s.file=a.file
            LEFT JOIN accepted_closures c ON c.file=a.file
            WHERE a.outcome IN ('Published','Aborted') AND s.file IS NULL AND c.file IS NULL
            ORDER BY a.ordinal""")]

    def settle(self, file, *, query, close):
        """Discharge terminal debt without changing the scheduling boundary.

        An original journal can be temporarily unreachable. A lost close reply
        never proves completion. After restart, query before attempting close.
        """
        if type(file) is not int or not is_stripe_policy(self.config):
            raise ValueError("expected a stripe entry")
        remaining = self.pending_cleanup()
        row = self.db.execute("SELECT outcome FROM actions WHERE file=?", (file,)).fetchone()
        if not row or row[0] not in ("Published", "Aborted"):
            raise ValueError("only a terminal native repair can be settled")
        if file not in remaining:
            return "settled"
        job = self.config["jobs"][str(file)]
        binding = self._saved_binding(file)
        for attempt in range(2):
            result = query(job["run_dir"])
            if result is None or result.get("failure") is not None or result.get("revalidated") is not True:
                return "unknown"
            if _cleanup_observation(job, binding, result) != row[0]:
                raise ValueError("native query contradicts the recorded terminal state")
            if result["all_cleanup_complete"]:
                with self.db:
                    cursor = self.db.execute("""INSERT INTO stripe_settlements(file,terminal)
                        SELECT file,? FROM actions WHERE file=? AND outcome=? AND operation=? AND child=?""",
                        (encode(result), file, row[0], binding["operation"], binding["child"]))
                    if cursor.rowcount != 1:
                        raise ValueError("terminal action changed during cleanup")
                return "settled"
            if not attempt:
                close(job["run_dir"])
        return "pending"

    def _saved_input(self, file):
        row = self.db.execute("SELECT operation,binding FROM stripe_inputs WHERE file=?", (file,)).fetchone()
        if row is None:
            return None, None
        record = json.loads(row[1])
        binding = _binding_fields(record)
        if row[0] != binding["operation"]:
            raise ValueError("indexed operation differs from its durable binding")
        original = record.get("source_snapshot")
        if original is not None:
            job = self.config["jobs"][str(file)]
            _verify_source(job, binding, original)
            _allocations(job, job["source"], original)
        return binding, original

    def _saved_binding(self, file):
        return self._saved_input(file)[0]

    def _closing(self, file):
        return self.db.execute("SELECT 1 FROM accepted_closures WHERE file=?", (file,)).fetchone() is not None

    def begin_accepted_close(self, query, snapshots):
        """Persist the reason before giving permission to close the original SDK run.

        snapshots(file, job) returns the preparation export (or None to use
        the source saved at bind) and the inspection export. Keep the inspection range pinned through
        this decision. A failed or missing query never authorizes cleanup.
        """
        self._require_live_epoch()
        file = self.restore().inflight
        if not is_stripe_policy(self.config) or file is None:
            raise ValueError("expected an in-flight stripe repair")
        job = self.config["jobs"][str(file)]
        binding, prepared = self._saved_input(file)
        if binding is None or self._closing(file):
            raise ValueError("expected an original binding without a prior close decision")
        result = query(job["run_dir"])
        if result is None or result.get("failure") is not None or result.get("revalidated") is not True:
            return "unknown"
        if (result.get("state") == "Missing" and result.get("observed") is False
                and result.get("published") is False and _binding(job, result) == binding):
            return "unknown"
        if _cleanup_observation(job, binding, result) != "Planned":
            raise ValueError("repair already terminal; reconcile the original query")
        pair = snapshots(file, json.loads(encode(job)))
        if pair is None:
            return "unknown"
        original, current = pair
        if prepared is not None:
            if original is not None:
                _verify_source(job, binding, original)
                if (any(original[k] != prepared[k] for k in ("birth", "shard_bytes", "owner", "root"))
                        or _allocations(job, job["source"], original) != _allocations(job, job["source"], prepared)):
                    raise ValueError("supplied preparation export differs from the one bound to the repair")
            original = prepared
        if original is None:
            return "unknown"
        witness = (result, original, current)
        if not _source_replaced(job, binding, witness):
            return "unchanged"
        with self.db:
            cursor = self.db.execute("""INSERT INTO accepted_closures(file,witness)
                SELECT file,? FROM actions WHERE file=? AND operation=? AND child=? AND outcome IS NULL""",
                (encode(witness), file, binding["operation"], binding["child"]))
            if cursor.rowcount != 1:
                raise ValueError("repair already resolved or binding changed")
        return "close-debt"

    def inspect_reservation(self, file, *, query, snapshots, clock, arrivals):
        """Resolve a root change between registration and native preparation.

        Never submit or close here. For an unchanged stripe only the new root
        is bound. A replacement retires the old candidate with both witnesses.
        """
        self._require_live_epoch()
        if type(file) is not int or not is_stripe_policy(self.config):
            raise ValueError("expected a stripe reservation")
        planner = self.restore()
        if file in planner.superseded and self._saved_binding(file) is None:
            return "Superseded"
        if planner.inflight != file or self._closing(file):
            raise ValueError("selected file is not the active reservation")
        if self._saved_binding(file) is not None:
            return "bound"
        job = self.config["jobs"][str(file)]
        missing = query(job["run_dir"])
        if missing is None or missing.get("failure") is not None or missing.get("revalidated") is not True:
            return "unknown"
        original, current = snapshots()
        if not _reservation_changed(job, missing, original, current):
            self._prepare(file, lambda *_: (missing, current), recovering=True)
            return "bound"
        stripe = job["expect"]["stripe_decimal"]
        proof = {"missing": missing}
        for name, table in (("original", original), ("current", current)):
            proof[name] = dict(_selected_source(table, stripe), metadata_observation_only=table["metadata_observation_only"],
                               gc_authorized=table["gc_authorized"])
        return self.supersede_unbound(lambda *_: proof, clock, arrivals)

    def supersede_unbound(self, inspect, clock, arrivals):
        """Retire an unsubmitted reservation after a newer immutable stripe revision is observed.

        inspect(candidate, job) queries the registered journal and returns that
        receipt and the active range export at its captured root. This only
        discharges work for the old revision; a replacement has its own lifecycle.
        """
        self._require_live_epoch()
        planner = self.restore()
        file = planner.inflight
        if not is_stripe_policy(self.config) or file is None or self._saved_binding(file) is not None:
            raise ValueError("only an unbound stripe reservation can be superseded")
        job = self.config["jobs"][str(file)]
        evidence = inspect(file, json.loads(encode(job)))
        if evidence is None:
            return "unknown"
        _verify_supersession(job, evidence)
        now = clock()
        events = list(arrivals(planner.boundary, now))
        for ns, path in events:
            planner.observe(ns, path)
        planner.supersede(file, now)
        with self.db:
            cursor = self.db.execute("""UPDATE actions SET outcome='Superseded',observed_ns=?,arrivals=?
                WHERE file=? AND outcome IS NULL AND operation IS NULL AND child IS NULL""", (now, encode(events), file))
            if cursor.rowcount != 1:
                raise ValueError("reservation is no longer unsubmitted")
            self.db.execute("INSERT INTO supersessions(file,evidence) VALUES (?,?)", (file, encode(evidence)))
        return "Superseded"

    def _prepare(self, file, callback, *, recovering):
        self._require_live_epoch()
        job = self.config["jobs"][str(file)]
        evidence = callback(file, json.loads(encode(job)))
        if evidence is None:
            return ("unbound", file)
        if not isinstance(evidence, (tuple, list)) or len(evidence) != 2:
            raise ValueError("provide the SDK receipt and the original allocation export")
        result, manifest = evidence
        query = recovering and isinstance(result, dict) and result.get("command") == "mode4-query-repair"
        if not _unused_repair(result, query=query):
            raise ValueError("expected an unused native repair journal")
        binding = _binding(job, result)
        _verify_source(job, binding, manifest)
        # Older producers supplied only revision metadata. Such registrations
        # can still proceed and need their archived full export during recovery.
        if "metadata_observation_only" in manifest or any(
                "allocations" in row for row in manifest["revisions"]
                if row["stripe_decimal"] == job["expect"]["stripe_decimal"]):
            _allocations(job, job["source"], manifest)
            binding["source_snapshot"] = _selected_source(manifest, job["expect"]["stripe_decimal"])
        with self.db:
            cursor = self.db.execute("""UPDATE actions SET operation=?,child=?
                WHERE file=? AND outcome IS NULL AND operation IS NULL AND child IS NULL""",
                                     (binding["operation"], binding["child"], file))
            if cursor.rowcount != 1:
                raise ValueError("reservation is no longer unsubmitted")
            self.db.execute("INSERT INTO stripe_inputs VALUES (?,?,?)",
                            (file, binding["operation"], encode(binding)))
        return ("dispatch", file)

    def reconcile(self, query, clock, arrivals):
        """Read the original SDK journal through the native query and consume arrivals up to its receipt.

        query(run_dir) returns the JSON object emitted by mode4-query-repair.
        arrivals(begin,end) replays the dispatcher's durable input in [begin,end).
        An unavailable journal, an unconfirmed RPC or a planned repair remains in flight.
        """
        self._require_live_epoch()
        planner = self.restore()
        file = planner.inflight
        if file is None:
            raise ValueError("no dispatched repair to reconcile")
        job = self.config["jobs"][str(file)]
        stripes = is_stripe_policy(self.config)
        saved_binding = self._saved_binding(file) if stripes else None
        closing = stripes and self._closing(file)
        if stripes and saved_binding is None:
            raise ValueError("cannot confirm a stripe before binding the original journal")
        result = query(job["run_dir"])
        if result is None:
            return "unknown"
        if (type(result.get("schema")) is not int or result["schema"] != 1
                or result.get("command") != "mode4-query-repair"):
            raise ValueError("expected a version-1 native repair query")
        if "failure" not in result or result["failure"] is not None or result.get("revalidated") is not True:
            return "unknown"
        if stripes and _binding(job, result) != saved_binding:
            raise ValueError("native query does not match the prepared operation and captured root")
        if (stripes and result.get("observed") is False and result.get("state") == "Missing"
                and result.get("published") is False):
            if not _unused_repair(result):
                raise ValueError("inconsistent unused native journal")
            return "unknown" if closing else "Missing"
        if result.get("observed") is not True:
            return "unknown"
        if not stripes:
            _check_geometry(job, result)
        operation, child = _operation_pair(result.get("operation"), result.get("child"))
        saved = self.db.execute("SELECT operation,child FROM actions WHERE file=?", (file,)).fetchone()
        if saved != (None,None) and saved != (operation,child):
            raise ValueError("native operation identity changed")
        state = result["state"]
        if state not in ("Published","Aborted","Planned") or result.get("published") is not (state == "Published"):
            raise ValueError("inconsistent native repair state")
        if closing:
            witness, = self.db.execute("SELECT witness FROM accepted_closures WHERE file=?", (file,)).fetchone()
            _cleanup_observation(job, saved_binding, result, planned=json.loads(witness)[0])
            if state == "Planned" or not result["all_cleanup_complete"]:
                return "close-debt"
        elif stripes:
            _check_progress(result, require_flags=False)
        if stripes and state == "Published":
            if type(result.get("output_drained")) is not bool:
                raise ValueError("published stripe lacks a native output drain observation")
            if not result["output_drained"]:
                return "awaiting-output"
        outcome = now = events_json = None
        if state != "Planned":
            now = clock()
            events = list(arrivals(planner.boundary, now))
            for ns, path in events:
                planner.observe(ns, path)
            if state == "Published":
                planner.complete(file,now)
            elif closing:
                planner.supersede(file,now)
            else:
                planner.fail(file,now)
            outcome = "Superseded" if state == "Aborted" and closing else state
            events_json = encode(events)
        with self.db:
            if stripes and closing != self._closing(file):
                raise ValueError("repair close decision changed during observation")
            cursor = self.db.execute("""UPDATE actions SET operation=?,child=?,outcome=?,observed_ns=?,arrivals=?
                WHERE file=? AND outcome IS NULL AND ((operation IS NULL AND child IS NULL) OR (operation=? AND child=?))""",
                                     (operation, child, outcome, now, events_json, file, operation, child))
            if cursor.rowcount != 1:
                raise ValueError("repair already resolved or operation changed")
            if closing:
                self.db.execute("UPDATE accepted_closures SET terminal=? WHERE file=?", (encode(result), file))
            elif stripes and outcome is not None and result.get("all_cleanup_complete") is True:
                _cleanup_observation(job, saved_binding, result)
                self.db.execute("INSERT INTO stripe_settlements VALUES (?,?)", (file, encode(result)))
        return outcome or state

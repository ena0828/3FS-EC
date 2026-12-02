"""Plan or exercise a dedicated 10+2+2 deployment using the native mode4 file CLI."""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import random
import re
import sys
import time
import uuid
from pathlib import Path, PurePosixPath

import inventory
from remote import Remote

HERE = Path(__file__).resolve().parent
MODES = ("central", "pipeline", "helper-return", "helper-direct")
NATIVE_ID = ("client_namespace", "session", "operation", "inode_decimal", "incarnation", "birth")
REPAIR_ID = ("cluster", "client_namespace", "inode_decimal", "incarnation", "session", "operation",
             "child", "plan", "source_pin", "captured_root", "captured_sequence_decimal",
             "captured_epoch_decimal", "stripe_decimal", "replacement_mask_decimal", "strategy")
FDB_CONFLICT = {"code": 1001, "message": "Transaction::Conflict(1001) FDB error: 1020, msg: "
                "Transaction not committed due to conflict with another transaction"}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def match(obj, **expected):
    for key, value in expected.items():
        need(key in obj and type(obj[key]) is type(value) and obj[key] == value, "unexpected " + key)


def identity(obj, fields):
    need(all(isinstance(obj.get(k), str) and obj[k] for k in fields), "missing native operation identity")
    return {key: obj[key] for key in fields}


def save(path, value):
    with path.open("x", encoding="utf8") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def payload(args):
    cap = 10 * args.shard_bytes
    if args.input is not None:
        need(0 < args.input.stat().st_size <= cap, "input must fit one nonempty stripe")
        data = args.input.read_bytes()
        info = {"source": "file", "name": args.input.name}
    elif args.qwen_events is not None:
        manifest = json.loads(args.qwen_events.with_name("manifest.json").read_text("utf8"))
        match(manifest, schema="ec-kv-conversion/v1", status="complete")
        match(manifest["source"], commit="5f7439c51ec248a0c585f7d90a41a6f57773b912")
        match(manifest["parameters"], payload_algorithm="sha256-counter-v1", block_tokens=128)
        digest = hashlib.sha256()
        count, selected = 0, None
        with args.qwen_events.open("rb") as stream:
            for line in stream:
                digest.update(line)
                if selected is None:
                    row = json.loads(line)
                    if row.get("kind") == "input_block_observation":
                        if count == args.qwen_index:
                            selected = row
                        count += 1
        match(manifest, events_sha256=digest.hexdigest())
        need(selected is not None, "block observation index outside the Qwen event file")
        spec = importlib.util.spec_from_file_location("kv_trace", HERE.parent / "traces/kv_trace.py")
        kv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(kv)
        obj = selected["object"]
        data = b"".join(kv.iter_payload(obj["key_sha256"], int(obj["logical_bytes_decimal"])))
        info = {"source": "qwen-observed-block-synthetic-bytes", "events_sha256": digest.hexdigest(),
                "source_commit": manifest["source"]["commit"], "observation_index": args.qwen_index,
                "request_id": selected["request_id"], "object_key": obj["key_sha256"]}
    else:
        data = hashlib.shake_256(b"3fs-ec-cluster-test-input-v1").digest(cap)
        info = {"source": "shake256-fixed-seed", "seed": "3fs-ec-cluster-test-input-v1"}
    need(0 < len(data) <= cap and any(data), "expected nonempty, non-hole data in exactly one stripe")
    return data, {**info, "bytes": len(data), "sha256": sha(data)}


def schedule(args):
    if not args.matrix_mode:
        row = {"strategy": args.strategy, "failures": args.failures, "window": args.window,
               "failed_shards": list(args.failed_shards),
               "background": "none" if args.degraded_only or not args.failures else "repair"}
        if args.omit_survivor is not None:
            row["omit_survivor"] = args.omit_survivor
        if row["background"] == "repair":
            row["source_order"] = args.source_order if args.source_order is not None else repair_geometry(row)[2]
        return [dict(row, block=i) for i in range(args.repeats)]
    result = []
    rng = random.Random(args.seed)
    for repeat in range(args.repeats):
        rows = [dict(block=repeat, strategy=s, failures=k, failed_shards=list(range(k)), window=w, background="repair")
                for s in MODES for k in (1, 2) for w in (1, 2)]
        for count in ((0, 1, 2) if args.foreground_reads else (0,)):
            rows.append(dict(block=repeat, strategy="central", failures=count, failed_shards=list(range(count)),
                             window=1, background="none"))
        rng.shuffle(rows)
        result.extend(rows)
    return result


def repair_geometry(row):
    """Map logical losses to a bit mask, ten surviving sources and the two provisioned spare targets."""
    count = row["failures"]
    losses = row.get("failed_shards", list(range(count)))  # Results from the original fixed-slot matrix.
    need(0 <= count <= 2 and len(losses) == count and losses == sorted(set(losses)) and
         all(type(slot) is int and 0 <= slot < 12 for slot in losses), "invalid failed shard geometry")
    placement = list(range(12))
    for spare, slot in enumerate(losses, start=12):
        placement[slot] = spare
    survivors = [slot for slot in range(12) if slot not in losses]
    omitted = row.get("omit_survivor")
    if omitted is not None:
        need(count == 1 and type(omitted) is int and omitted in survivors,
             "omit-survivor must be a healthy logical shard in a single-loss repair")
        survivors.remove(omitted)
    default_sources = survivors[:10]
    sources = row.get("source_order", default_sources)
    need(isinstance(sources, list) and len(sources) == 10 and all(type(slot) is int for slot in sources)
         and sorted(sources) == default_sources, "source order must permute exactly the ten selected survivors")
    return losses, sum(1 << slot for slot in losses), sources, placement


def check_snapshot(doc, session, range_id, selected, physical_pool, bundle, info, shard):
    match(doc, schema=1, kind="ec_tree_read_allocations", scope="captured_read_snapshot", cluster=bundle,
          network_io_performed=False, gc_authorized=False, metadata_observation_only=True, range=range_id,
          birth=session["birth"], session=session["session"], shard_bytes=shard)
    match(doc["object"], inode_decimal=session["inode_decimal"], incarnation=session["incarnation"])
    match(doc["owner"], client_namespace=session["client_namespace"])
    match(doc["journal"], snapshot_state="released")
    match(doc["selection"], offset_decimal="0", requested_length_decimal=str(info["bytes"]+1),
          readable_length_decimal=str(info["bytes"]), stripe_count=1)
    need(len(doc["revisions"]) == len(doc["slots"]) == 1, "expected one materialized stripe")
    r = doc["revisions"][0]
    match(r, stripe_decimal="0", logical_length_decimal=str(info["bytes"]), content_sha256=info["sha256"])
    match(doc["slots"][0], kind="data", stripe_decimal="0", revision_decimal=r["revision_decimal"])
    need(len(r["endpoints"]) == len(r["allocations"]) == 12, "incomplete physical binding")
    need(len(physical_pool) == 12, "missing discovery record for a selected target")
    for index, slot in enumerate(selected):
        discovered = physical_pool[index]
        match(discovered, node=10001+slot, chain=910001+slot, target=1100001+slot)
        match(r["endpoints"][index], shard=index, node_decimal=str(10001+slot), chain_decimal=str(910001+slot),
              target_decimal=str(1100001+slot), engine_uuid=discovered["engine_uuid"],
              target_incarnation=discovered["target_incarnation"])
    need({a["shard"] for a in r["allocations"]} == set(range(12)) and
         len({a["allocation"] for a in r["allocations"]}) == 12, "invalid allocation set")
    return r


def check_repair(record, row, inv, session, released):
    _, mask, sources, _ = repair_geometry(row)
    mode, _, delivery = row["strategy"].partition("-")
    match(record, schema=1, observed=True, published=True, state="Published", output_drained=True,
          revalidated=True, failure=None, source_released=released, all_cleanup_complete=released,
          strategy=mode, delivery=delivery or "return", window=row["window"], stripe_decimal="0",
          replacement_mask_decimal=str(mask), source_order=sources,
          cluster=inv["cluster_id"], inode_decimal=session["inode_decimal"], incarnation=session["incarnation"],
          session=session["session"], client_namespace=session["client_namespace"])
    return identity(record, REPAIR_ID)


class Case:
    def __init__(self, inv, client, base, folder, index, row, info, data, shard, foreground, pool):
        import deploy
        self.deploy, self.inv, self.client, self.base = deploy, inv, client, base
        self.area = base / f"case-{index:04d}"
        self.folder = folder / self.area.name
        self.folder.mkdir()
        self.client.run(["mkdir", "-m", "700", str(self.area)])
        self.row, self.info, self.data, self.shard, self.foreground = row, info, data, shard, foreground
        self.session = self.area / "session"
        self.log = {"parameters": row, "commands": [], "control_actions": [], "case_remote": str(self.area)}
        boot_id = Path("/proc/sys/kernel/random/boot_id")
        self.log["operator_boot_id"] = boot_id.read_text().strip() if boot_id.is_file() else None
        self.boot = None
        self.stopped = []
        self.physical_pool = pool

    def descriptor(self, label, action, run, **options):
        return {"label": label, "action": action, "options": {"run_dir": str(self.area / run), **options}}

    def call(self, *items, paired=False, observe_conflict=False, observe_write_timeout=False):
        lanes = [[items[0]], items[1:]] if paired else [items]
        req = json.dumps(lanes).encode()
        start_wall = time.time_ns()
        start_monotonic = time.monotonic_ns()
        response = self.client.run(["python3", "-B", str(self.base / "case_client.py"), self.inv["root"],
                                    str(self.area)], input_bytes=req, timeout=940*max(len(lane) for lane in lanes))
        elapsed = time.monotonic_ns()-start_monotonic
        self.log.setdefault("operator_batches", []).append(
            {"labels": [i["label"] for i in items], "actions": [i["action"] for i in items],
             "wall_start_ns": start_wall, "wall_end_ns": time.time_ns(), "monotonic_elapsed_ns": elapsed})
        document = json.loads(response.stdout)
        self.log["commands"].extend(document["commands"])
        need(self.boot is None or self.boot == document["boot"], "client rebooted during case")
        self.boot = document["boot"]
        self.log["client_boot"] = self.boot
        commands = document["commands"]
        need(len(commands) == len(items), "unexpected native command count")
        for item, cmd in zip(items, commands):
            match(cmd, label=item["label"], action=item["action"])
            if cmd["action"] == "pwrite":
                self.log["write_first_attempt_succeeded"] = cmd["exit_code"] == 0
            if cmd["exit_code"] != 0:
                conflict = (observe_conflict and cmd["action"] in ("repair","resume-repair") and
                            len(cmd["business"]) == 1 and cmd["business"][0].get("failure") == FDB_CONFLICT)
                write_timeout = (observe_write_timeout and not paired and len(items) == 1 and
                                 cmd["action"] == "pwrite" and len(cmd["business"]) == 2 and
                                 all(isinstance(r, dict) and type(r.get("error_code")) is int
                                     and r["error_code"] == 2005 for r in cmd["business"]))
                need(cmd["exit_code"] == 1 and (conflict or write_timeout),
                     "nonzero native command " + item["label"] + "; retain client logs and original journal")
            need(cmd["business"], "no native business response; retain client logs")
        return [cmd["business"] for cmd in commands]

    def one(self, label, action, run, **options):
        records = self.call(self.descriptor(label, action, run, **options))[0]
        need(len(records) == 1, "unexpected native response count")
        return records[0]

    def read_args(self, name, session=None):
        return self.descriptor(name, "read", name, session_run_dir=str(session or self.session), offset_decimal="0",
                               length_decimal=str(len(self.data)+1), output_file=str(self.area / (name+".bin")))

    def inspect_read(self, name, rows):
        need(len(rows) == 1, "unexpected read responses")
        obj = rows[0]
        match(obj, error_code=0, data_ready=True, all_cleanup_complete=False,
              readable_length_decimal=str(len(self.data)))
        remote = self.area / (name+".bin")
        local = self.folder / (name+".bin")
        self.client.get(str(remote), local)
        need(local.read_bytes() == self.data, "native read bytes differ: " + name)
        return identity(obj, ("range",))["range"]

    def finish_read(self, name, range_id):
        done = self.one("release-"+name, "release-read", name)
        match(done, range=range_id, all_cleanup_complete=True, error_code=0)

    def snapshot(self, name, range_id, selected):
        export = self.area / (name+"-allocations.json")
        value = self.one("export-"+name, "export-read-allocations", name, output_file=str(export))
        match(value, kind="ec_tree_read_allocations_exported", network_io_performed=False)
        local = self.folder / export.name
        self.client.get(str(export), local)
        return check_snapshot(json.loads(local.read_text("utf8")), self.fixed, range_id, selected, self.physical_pool,
                              self.inv["cluster_id"], self.info, self.shard)

    def read(self, name, selected=None):
        range_id = self.inspect_read(name, self.call(self.read_args(name))[0])
        if selected is None:
            return range_id
        self.finish_read(name, range_id)
        return self.snapshot(name, range_id, selected)

    def control(self, label, function, arg):
        entry = {"label": label, "argument": arg}
        self.log["control_actions"].append(entry)
        # Persist intent before sending a control request. Unknown SSH outcomes require inspection.
        save(self.folder / (label+"-intent.json"), entry)
        outcome = function(self.inv, arg)
        entry["outcome"] = outcome
        save(self.folder / (label+"-observed.json"), entry)
        if label.startswith("stop-"):
            match(outcome, name=f"storage-{10001+arg}", running=False, signal="SIGKILL")
            need(isinstance(outcome["identity"]["pid"], int) and outcome["identity"]["pid"] > 0,
                 "missing stopped process identity")
        elif label.startswith("restart-"):
            match(outcome, name=f"storage-{10001+arg}", running=True)
            original = next(a["outcome"]["identity"] for a in self.log["control_actions"] if a["label"] == f"stop-{arg}")
            need(outcome["identity"] != original, "no new owned process incarnation")
        elif label.endswith("-placement"):
            match(outcome, effective_verified=True)
            match(outcome["placement"], slots=arg)
            self.physical_pool = outcome["placement"]["pool"]

    def reconcile_repair(self, first, first_clock, *, measure=False):
        """Observe and, only on exact FDB conflict, resume the accepted immutable original intent."""
        original = identity(first, REPAIR_ID)
        record_hash = first_clock.get("record_data_sha256")
        need(isinstance(record_hash, str) and len(record_hash) == 64, "missing immutable repair journal")

        def same_journal(value):
            need(identity(value, REPAIR_ID) == original and self.log["commands"][-1]["record_data_sha256"] == record_hash,
                 "same-run reconciliation changed repair identity or immutable body")
            match(value, source_order=first["source_order"], window=first["window"], delivery=first["delivery"])

        options = {"repair_metrics": "true"} if measure else {}
        for i in range(self.row["conflict_retries"]):
            observed = self.one(f"conflict-query-{i}", "query-repair", "repair", **options)
            same_journal(observed)
            match(observed, revalidated=True, failure=None)
            if observed["state"] == "Published" and observed["output_drained"]:
                return observed
            need(observed["state"] in ("Missing", "Planned", "Published"), "cannot resume terminal/unknown repair state")
            item = self.descriptor(f"conflict-resume-{i}", "resume-repair", "repair", **options)
            records = self.call(item, observe_conflict=True)[0]
            need(len(records) == 1, "unexpected same-run repair response")
            result = records[0]
            same_journal(result)
            if result["failure"] is None and self.log["commands"][-1]["exit_code"] == 0:
                return result
            match(result, failure=FDB_CONFLICT)
        raise ValueError("FDB 1020 on the original repair journal; retry allowance exhausted, retain all evidence")

    def execute(self):
        payload_file = self.base / "input.bin"
        path = "/ec-lab/" + self.base.name + "-" + self.area.name
        self.create_file(path, payload_file)
        self.check_lifecycle()

    def reconcile_write(self, first, command):
        """Query one timed-out write using the same immutable journal, without issuing another write."""
        journal, outcome = first
        length = str(len(self.data))
        match(journal, schema=1, kind=2, error_code=2005, offset_decimal="0", length_decimal=length,
              client_namespace=self.fixed["client_namespace"], session=self.fixed["session"])
        keys = ("client_namespace", "session", "operation")
        original = identity(journal, keys)
        for key in ("confirmed_prefix_decimal","cleaned_mask_decimal","sequence_decimal"):
            need(isinstance(journal.get(key), str) and re.fullmatch(r"0|[1-9][0-9]*", journal[key]),
                 "missing or invalid initial write journal field: "+key)
        need(type(journal.get("parent_state")) is int and int(journal["confirmed_prefix_decimal"]) <= len(self.data),
             "invalid initial write parent observation")
        match(outcome, observed=True, error_code=2005, confirmed_prefix_decimal=journal["confirmed_prefix_decimal"])
        need(all(type(outcome.get(k)) is bool for k in ("logical_closed","logical_complete","all_cleanup_complete")) and
             isinstance(outcome.get("revalidated_prefix_decimal"), str) and
             re.fullmatch(r"0|[1-9][0-9]*", outcome["revalidated_prefix_decimal"]) and
             int(outcome["revalidated_prefix_decimal"]) <= int(journal["confirmed_prefix_decimal"]),
             "incomplete initial write outcome")
        record_hash = command.get("record_json_sha256")
        need(isinstance(record_hash, str) and re.fullmatch("[0-9a-f]{64}", record_hash), "missing immutable write journal")
        query = self.descriptor("query-timed-out-write", "query", "write")
        query["expected_record_json_sha256"] = record_hash
        rows = self.call(query)[0]
        check = self.log["commands"][-1]
        match(check, exit_code=0, record_json_sha256_before=record_hash, record_json_sha256=record_hash)
        need(len(rows) == 2, "write query must return journal and outcome")
        result, verified = rows
        match(result, schema=1, kind=2, **original, offset_decimal="0", length_decimal=length,
              confirmed_prefix_decimal=length, cleaned_mask_decimal="1", parent_state=2, error_code=0)
        seq = result.get("sequence_decimal")
        need(isinstance(seq, str) and re.fullmatch(r"0|[1-9][0-9]*", seq) and
             int(seq) >= int(journal["sequence_decimal"]), "original write sequence regressed")
        match(verified, observed=True, logical_closed=True, logical_complete=True, all_cleanup_complete=True,
              error_code=0, confirmed_prefix_decimal=length, revalidated_prefix_decimal=length)
        self.log["write_reconciliation"] = {"operation":original["operation"], "record_json_sha256":record_hash,
                                            "initial_error_code":2005, "query_label":query["label"]}
        return rows

    def create_file(self, path, payload_file):
        created = self.one("create", "create", "session", file_path=path, shard_bytes=self.shard, permission=384,
                           session_rights=3)
        match(created, session_state=1, shard_bytes=self.shard, error_code=0)
        self.fixed = identity(created, NATIVE_ID)
        item = self.descriptor("write", "pwrite", "write", session_run_dir=str(self.session),
                               offset_decimal="0", input_file=str(payload_file))
        write_rows = self.call(item, observe_write_timeout=self.row.get("query_timed_out_write", False))[0]
        first = self.log["commands"][-1]
        if not self.log["write_first_attempt_succeeded"]:
            write_rows = self.reconcile_write(write_rows, first)
        need(len(write_rows) == 2, "pwrite must return journal and outcome")
        match(write_rows[0], error_code=0, offset_decimal="0", length_decimal=str(len(self.data)))
        match(write_rows[1], error_code=0, observed=True, logical_complete=True, logical_closed=True,
              all_cleanup_complete=True, confirmed_prefix_decimal=str(len(self.data)),
              revalidated_prefix_decimal=str(len(self.data)))

    def check_lifecycle(self):
        originals = list(range(12))
        losses, mask, sources, replacements = repair_geometry(self.row)
        before = self.read("healthy", originals)
        if self.foreground:
            opened = self.one("open-foreground", "open", "foreground-session",
                              inode_decimal=self.fixed["inode_decimal"], birth=self.fixed["birth"],
                              incarnation=self.fixed["incarnation"], session_rights=1)
            match(opened, error_code=0, session_state=1, inode_decimal=self.fixed["inode_decimal"],
                  birth=self.fixed["birth"], incarnation=self.fixed["incarnation"])
            fg_fixed = identity(opened, NATIVE_ID)

        pending = []
        for slot in losses:
            self.stopped.append(slot)
            self.control(f"stop-{slot}", self.deploy.fault_stop, slot)
        if losses:
            pending.append(("degraded", self.read("degraded")))

        repairing = self.row["background"] == "repair"
        items = []
        if repairing:
            self.control("replace-placement", self.deploy.set_placement, replacements)
            strategy, _, delivery = self.row["strategy"].partition("-")
            repair = self.descriptor("repair", "repair", "repair", session_run_dir=str(self.session),
                                     repair_stripe_decimal="0", repair_mask_decimal=str(mask),
                                     repair_source_order=",".join(map(str, sources)),
                                     repair_mode=strategy, repair_window_decimal=str(self.row["window"]),
                                     repair_metrics="true")
            if delivery:
                repair["options"]["repair_delivery"] = delivery
            items.append(repair)
        for index in range(self.foreground):
            items.append(self.read_args(f"foreground-{index:03d}", self.area/"foreground-session"))
        measured = self.call(*items, paired=repairing and self.foreground > 0, observe_conflict=repairing) if items else []
        repair_clock = self.log["commands"][-len(items)] if repairing else None
        if self.foreground:
            clocks = self.log["commands"][-len(measured):]
            offset = int(repairing)
            observations = []
            self.log["foreground_reads"] = observations
            for rows, cmd in zip(measured[offset:], clocks[offset:]):
                overlap = 0
                if repairing:
                    overlap = max(0, min(clocks[0]["end_ns"], cmd["end_ns"]) -
                                  max(clocks[0]["start_ns"], cmd["start_ns"]))
                name = cmd["label"]
                pending.append((name, self.inspect_read(name, rows)))
                observations.append(dict(label=name, elapsed_ns=cmd["elapsed_ns"], cli_overlap_ns=overlap,
                                         byte_equal=True, bytes=len(self.data)))
            self.log["foreground_overlapping_cli_reads"] = sum(r["cli_overlap_ns"] > 0 for r in observations)
        if repairing:
            need(len(measured[0]) == 1, "unexpected repair responses")
            initial = measured[0][0]
            self.log["repair_first_attempt_succeeded"] = repair_clock["exit_code"] == 0
            if not self.log["repair_first_attempt_succeeded"]:
                match(initial, failure=FDB_CONFLICT)
                initial = self.reconcile_repair(initial, repair_clock)
            repair_id = check_repair(initial, self.row, self.inv, self.fixed, False)
            reread = self.one("query-repair", "query-repair", "repair")
            need(check_repair(reread, self.row, self.inv, self.fixed, False) == repair_id, "repair identity changed")
            after = self.read("published", replacements)
            need(int(after["revision_decimal"]) > int(before["revision_decimal"]), "published revision did not advance")

        for slot in tuple(self.stopped):
            self.control(f"restart-{slot}", self.deploy.fault_start, slot)
            self.stopped.remove(slot)
        for name, range_id in pending:
            self.finish_read(name, range_id)
        if self.foreground:
            done = self.one("close-foreground", "close", "foreground-session")
            match(done, session_state=3, error_code=0)
            need(identity(done, NATIVE_ID) == fg_fixed, "different foreground session closed")
        if repairing:
            closed = self.one("close-repair-debt", "close-repair-debt", "repair")
            need(check_repair(closed, self.row, self.inv, self.fixed, True) == repair_id, "closed different repair")
            restored = self.read("restored", replacements)
            need(restored["revision_decimal"] == after["revision_decimal"], "revision changed on restart")
            self.control("original-placement", self.deploy.set_placement, originals)
        elif losses:
            restored = self.read("restored", originals)
            need(restored["revision_decimal"] == before["revision_decimal"], "no-repair control revision changed")
        terminal = self.one("close", "close", "session")
        match(terminal, session_state=3, error_code=0)
        need(identity(terminal, NATIVE_ID) == self.fixed, "different session closed")
        self.log["state"] = ("passed-after-reconciliation" if self.log.get("repair_first_attempt_succeeded") is False
                             or self.log.get("write_first_attempt_succeeded") is False
                             else "passed")

    def run(self):
        try:
            self.execute()
        except BaseException as error:
            self.log["state"] = "failed-retained"
            self.log["error"] = str(error)
            for slot in tuple(self.stopped):
                try:
                    self.control(f"reconcile-start-{slot}", self.deploy.fault_start, slot)
                    self.stopped.remove(slot)
                except Exception as restore_error:
                    self.log.setdefault("restart_errors", []).append(str(restore_error))
            self.log["unconfirmed_original_slots"] = self.stopped
            raise
        finally:
            save(self.folder / "result.json", self.log)


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("plan", "run", "matrix"))
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--out", type=Path, required=True, help="new result directory on the controller")
    parser.add_argument("--query-timed-out-write", action="store_true",
                        help="on a journaled RPC 2005 pwrite, query its original journal once and verify full completion")
    parser.add_argument("--matrix", action="store_true", help="plan the full matrix without executing it")
    parser.add_argument("--degraded-only", action="store_true", help="stop nodes and test reads without background repair")
    parser.add_argument("--strategy", choices=MODES)
    parser.add_argument("--failures", type=int, choices=(0, 1, 2))
    parser.add_argument("--failed-shards", help="one or two distinct logical indices 0..11, e.g. 0,11; solo run/plan only")
    parser.add_argument("--omit-survivor", type=int, choices=range(12),
                        help="single loss only: omit this healthy shard from reconstruction; it is still copied")
    parser.add_argument("--source-order", help="permute the ten selected surviving logical shards for a single repair plan/run")
    parser.add_argument("--window", type=int, choices=(1, 2))
    parser.add_argument("--shard-bytes", type=int, choices=(65536, 131072), default=131072)
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--conflict-retries", type=int, choices=(0,1,2,3), default=0,
                        help="maximum same-journal FDB 1020 reconciliation attempts; excludes recovered arm from clean timings")
    parser.add_argument("--seed", type=int, default=76)
    foreground = parser.add_mutually_exclusive_group()
    foreground.add_argument("--foreground-probe", action="store_true", help="one foreground read during repair")
    foreground.add_argument("--foreground-reads", type=int, help="1 to 32 serial reads alongside the repair CLI")
    data = parser.add_mutually_exclusive_group()
    data.add_argument("--input", type=Path)
    data.add_argument("--qwen-events", type=Path, help="normalized events.jsonl; manifest.json must be alongside")
    parser.add_argument("--qwen-index", type=int, default=0, help="zero-based input_block_observation index")
    args = parser.parse_args(argv)
    need(1 <= args.repeats <= 100, "repeats must be 1..100")
    need(args.qwen_index >= 0 and (args.qwen_events or args.qwen_index == 0), "invalid Qwen observation index")
    need(not args.matrix or args.operation == "plan", "--matrix applies only to plan")
    args.matrix_mode = args.matrix or args.operation == "matrix"
    need(not args.matrix_mode or (args.strategy is None and args.failures is None and args.window is None and
                                  args.failed_shards is None and args.source_order is None and args.omit_survivor is None
                                  and not args.degraded_only),
         "matrix enumerates all strategies, failure counts and windows")
    args.strategy = args.strategy or "pipeline"
    if args.failed_shards is not None:
        fields = args.failed_shards.split(",")
        valid = {str(i) for i in range(12)}
        need(1 <= len(fields) <= 2 and len(set(fields)) == len(fields) and all(s in valid for s in fields),
             "failed-shards requires one or two different decimal indices 0..11")
        args.failed_shards = sorted(int(s) for s in fields)
        need(args.failures is None or args.failures == len(fields), "failed-shards count differs from --failures")
        args.failures = len(fields)
    if args.failures is None:
        args.failures = 1
    if args.failed_shards is None:
        args.failed_shards = list(range(args.failures))
    geometry = {"failures": args.failures, "failed_shards": args.failed_shards}
    if args.omit_survivor is not None:
        need(not args.degraded_only, "omit-survivor requires active repair")
        geometry["omit_survivor"] = args.omit_survivor
        repair_geometry(geometry)
    if args.source_order is not None:
        need(args.failures > 0 and not args.degraded_only, "--source-order requires an active repair")
        fields = args.source_order.split(",")
        valid = {str(i) for i in range(12)}
        need(len(fields) == 10 and all(s in valid for s in fields),
             "--source-order needs ten comma-separated logical shard IDs")
        args.source_order = [int(s) for s in fields]
        repair_geometry({**geometry, "source_order": args.source_order})
    args.window = args.window or 2
    if args.foreground_reads is not None:
        need(1 <= args.foreground_reads <= 32, "foreground-reads must be 1..32")
    args.foreground_reads = args.foreground_reads or int(args.foreground_probe)
    need(not args.degraded_only or args.failures > 0, "--degraded-only requires one or two failures")
    return args


@contextlib.contextmanager
def case_lease(inv, tag, control):
    import deploy
    lease = PurePosixPath(inv["root"]) / "case-experiment.lock"
    with deploy.case_owner(tag):
        with deploy.locked(inv):
            control.run(["mkdir", "-m", "700", str(lease)])
            control.run(["python3", "-c", "import pathlib,sys;pathlib.Path(sys.argv[1]).open('x').write(sys.argv[2])",
                         str(lease/"owner"), tag])
        # Preserve the lease if the body or a remote mutation raises.
        yield
        unlock = ("import pathlib,sys;p=pathlib.Path(sys.argv[1]);o=p/'owner';"
                  "o.read_text()==sys.argv[2] or sys.exit('owner changed');o.unlink();p.rmdir()")
        with deploy.locked(inv):
            control.run(["python3", "-c", unlock, str(lease), tag])


def main(argv=None, *, expected_cli_sha256=None):
    args = arguments(argv)
    inv = inventory.load(args.inventory)
    data, info = payload(args)
    cells = schedule(args)
    for cell in cells:
        cell["conflict_retries"] = args.conflict_retries
        if args.query_timed_out_write:
            cell["query_timed_out_write"] = True
    folder = args.out.resolve()
    folder.mkdir(parents=True, mode=0o700, exist_ok=False)
    plan = dict(schema=1, cluster_id=inv["cluster_id"], input=info, shard_bytes=args.shard_bytes,
                foreground_reads=args.foreground_reads, seed=args.seed, topology=inventory.describe(inv), cells=cells,
                scope="single-stripe storage process loss; topology declarations do not establish power-domain isolation")
    save(folder/"plan.json", plan)
    if args.operation == "plan":
        print("OFFLINE PLAN:", folder/"plan.json")
        return 0
    import deploy
    tag = "ec76-" + uuid.uuid4().hex
    root = PurePosixPath(inv["root"])
    lease = root / "case-experiment.lock"
    remote_dir = root / "cases" / tag
    control = Remote(inventory.host(inv, inv["control"]))
    client = Remote(inventory.host(inv, inv["client"]))
    # Cross-controller exclusion persists on uncertain outcomes. Cleanup requires the recorded owner.
    report = {"schema": 1, "run": tag, "state": "starting", "case_directory": str(remote_dir),
              "control_lock": str(lease), "inventory_sha256": sha(args.inventory.read_bytes()),
              "physical_host_power_loss_tested": False, "completed_cases": []}
    save(folder/"intent.json", report)
    acquired = False
    owner_scope = contextlib.ExitStack()
    try:
        acquired = True  # Lost SSH responses may conceal a successful lease acquisition.
        owner_scope.enter_context(case_lease(inv, tag, control))
        report["initial_services"] = deploy.assert_ready(inv)
        match(report["initial_services"]["placement"], slots=list(range(12)))
        client.run(["mkdir", "-p", "-m", "700", str(remote_dir.parent)])
        client.run(["mkdir", "-m", "700", str(remote_dir)])
        client.put(HERE/"case_client.py", str(remote_dir/"case_client.py"))
        with (folder/"input.bin").open("xb") as stream:
            stream.write(data)
        client.put(folder/"input.bin", str(remote_dir/"input.bin"))
        hash_paths = [remote_dir/"input.bin", remote_dir/"case_client.py", root/"bin/ec_file_cli", root/"client/file-client.toml"]
        result = client.run(["sha256sum", "--", *map(str, hash_paths)])
        hashes = [line.split(maxsplit=1)[0] for line in result.stdout.decode().splitlines()]
        need(len(hashes) == len(hash_paths) and hashes[:2] == [info["sha256"], sha((HERE/"case_client.py").read_bytes())],
             "uploaded payload or measurement wrapper differs")
        report["client_file_sha256"] = dict(zip(map(str, hash_paths), hashes))
        if expected_cli_sha256 is not None:
            report["expected_cli_sha256"] = expected_cli_sha256
            need(hashes[2] == expected_cli_sha256, "deployed FILE client differs from the frozen runtime")
        for index, row in enumerate(cells):
            case = Case(inv, client, remote_dir, folder, index, row, info, data, args.shard_bytes, args.foreground_reads,
                        report["initial_services"]["placement"]["pool"])
            case.run()
            report["completed_cases"].append(case.area.name)
            if case.log["state"] == "passed-after-reconciliation":
                report.setdefault("reconciled_cases", []).append(case.area.name)
        report["final_services"] = deploy.assert_ready(inv)
        match(report["final_services"]["placement"], slots=list(range(12)))
        owner_scope.close()
        acquired = False
        report["state"] = ("passed-after-reconciliation" if report.get("reconciled_cases") else "passed")
        print("NATIVE CASES PASSED:", len(cells), "result:", folder/"result.json")
        return 0
    except BaseException as exc:
        if acquired:
            owner_scope.__exit__(type(exc), exc, exc.__traceback__)
        report["error"] = str(exc)
        report["state"] = "failed-retained"
        raise
    finally:
        report["lock_may_require_reconciliation"] = acquired
        save(folder/"result.json", report)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, RuntimeError) as error:
        print("Case did not complete:", error, file=sys.stderr)
        sys.exit(1)

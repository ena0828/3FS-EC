#!/usr/bin/env python3
"""Bounded mode4 CLI functional acceptance against already running real services.

No service lifecycle, fault injection, throughput measurement or GC.
Only valid Planned truncate observations allow bounded SAME-run continuation.
The native journals own all persistent IDs. A failed phase is never resumed here.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import time
import uuid


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def decimal(obj, key):
    value = obj.get(key)
    require(type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", value) is not None,
            f"Missing/noncanonical decimal {key}")
    result = int(value)
    require(result < 2**64, f"Overflowing {key}")
    return result


def eq(obj, key, value):
    require(type(obj.get(key)) is type(value) and obj[key] == value, f"Unexpected {key}: {obj.get(key)!r}")


def identity(obj, keys):
    result = {key: obj.get(key) for key in keys}
    require(all(type(value) is str and value for value in result.values()), "Missing fixed identity field")
    return result


SESSION = ("client_namespace", "session", "operation", "inode_decimal", "incarnation", "birth")
REPAIR = ("cluster", "client_namespace", "inode_decimal", "incarnation", "session", "operation", "child",
          "plan", "source_pin", "captured_root", "captured_sequence_decimal", "captured_epoch_decimal",
          "stripe_decimal", "replacement_mask_decimal", "strategy")


TRUNCATE_KEYS = {"operation", "length_decimal", "observed", "published", "aborted",
                 "all_cleanup_complete", "error_code"}


def truncate_value(value, operation, length, pending=False):
    require(set(value) == TRUNCATE_KEYS, "Unexpected truncate JSON fields")
    eq(value, "observed", True)
    eq(value, "aborted", False)
    eq(value, "error_code", 0)
    require(type(value["published"]) is bool and type(value["all_cleanup_complete"]) is bool,
            "Truncate state flags must be boolean")
    require(decimal(value, "length_decimal") == length, "Truncate length changed")
    require(type(value["operation"]) is str and str(uuid.UUID(value["operation"])) == value["operation"]
            and uuid.UUID(value["operation"]).int != 0, "Invalid truncate operation")
    require(operation is None or value["operation"] == operation, "Original truncate operation changed")
    if pending or not value["published"]:
        eq(value, "published", False)
        eq(value, "all_cleanup_complete", False)
    return value


class Acceptance:
    def __init__(self, w, transport, wrapper, runner, folder, label, phase):
        self.w, self.transport, self.wrapper, self.runner = w, transport, wrapper, runner
        self.folder, self.label, self.phase = folder, label, phase
        self.runs = w.private_directory(folder / "runs", create=True)
        self.inputs = w.private_directory(folder / "inputs", create=True)
        self.outputs = w.private_directory(folder / "outputs", create=True)
        self.locks = {}
        self.records = {}
        self.input_locks = {}
        self.steps = []
        self.read_index = 0
        self.binary = runner.root / "bin/ec_file_cli"
        self.binary_identity = None

    def save(self, name, data):
        path = self.runner.report / name
        self.w.write_exclusive(path, self.w.json_data(data))
        self.transport.sync_parent(path)

    def hash(self, path):
        return self.transport.hash_file(self.w, path)

    def guard(self):
        require(not self.runner.stop_requested, "Stop requested; retain the original phase and journals")
        if self.binary_identity is not None:
            require(self.file_identity(self.binary) == self.binary_identity, "Native binary identity changed")
        for path, expected in {**self.locks, **self.input_locks, **self.records}.items():
            if path == str(self.binary):
                continue  # Full binary SHA at phase boundaries; avoid repeated large executable reads.
            require(self.hash(Path(path)) == expected, f"Immutable input changed: {path}")

    @staticmethod
    def file_identity(path):
        info = path.stat()
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def input(self, name, size):
        data = hashlib.shake_256(("3fs-mode4-cli-functional-v1/" + name).encode("ascii")).digest(size)
        path = self.inputs / (name + ".bin")
        self.w.write_exclusive(path, data)
        self.transport.sync_parent(path)
        self.input_locks[str(path)] = hashlib.sha256(data).hexdigest()
        self.save(name + "-input.json", {"recipe": "SHAKE256(UTF8(3fs-mode4-cli-functional-v1/NAME),bytes)",
                                       "name": name, "bytes": size, "path": str(path),
                                       "sha256": self.input_locks[str(path)], "synthetic": True})
        return path, data

    def parse(self, text):
        result = []
        for line in text.splitlines():
            if line.lstrip().startswith("{"):
                value = json.loads(line, object_pairs_hook=self.w.unique_object,
                                   parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))
                require(type(value) is dict, "Business JSON is not an object")
                self.w.exact_numbers(value)
                result.append(value)
        require(result, "Native command produced no business JSON")
        return result

    def capture_records(self, run):
        found = {}
        for relative in ("record.json", "record.data", "pwrite/record.json"):
            path = run / relative
            if path.exists():
                digest = self.hash(path)
                require(str(path) not in self.records or self.records[str(path)] == digest,
                        f"Fixed journal body changed: {path}")
                self.records[str(path)] = digest
                found[relative] = digest
        return found

    def invoke(self, action, run, *options, truncate_context=None):
        self.guard()
        friendly = ["--root", str(self.runner.root), action, "--run-dir", str(run), *map(str, options)]
        argv = self.wrapper.command(self.wrapper.parser().parse_args(friendly))
        index = len(self.runner.commands)
        item = {"index": index, "action": action, "run": str(run), "file_command_arguments": friendly,
                "argv": argv, "input_sha256": dict(self.input_locks), "checks_complete": False}
        self.steps.append(item)
        try:
            try:
                text = self.transport.command(self.runner, self.w, argv)
            except RuntimeError as error:
                log = self.runner.report / f"command-{index:03d}.log"
                expected = f"Admin command failed; inspect {log}; no automatic retry or restoration"
                if truncate_context is None or action not in ("truncate", "resume-truncate") or str(error) != expected:
                    raise
                require(not self.runner.stop_requested and self.runner.child is None
                        and len(self.runner.commands) == index + 1, "Interrupted or unjoined command is not progress")
                row = self.runner.commands[index]
                require(row.get("process_started") is True and row.get("process_exited") is True
                        and type(row.get("returncode")) is int and row["returncode"] == 1
                        and row.get("argv") == argv and argv[-1] == "mode4-" + action,
                        "Only the actual joined truncate exit 1 can carry Planned progress")
                text = self.w.regular_bytes(log, 2 * 1024**2).decode("utf-8")
                values = self.parse(text)
                require(len(values) == 1, "Pending truncate must emit exactly one JSON object")
                truncate_value(values[0], *truncate_context, pending=True)
                item["accepted_pending"] = True  # Preserve the actual returncode=1 in process evidence.
            values = self.parse(text)
            item["business"] = values
            item["journal_sha256"] = self.capture_records(run)
            require(item["journal_sha256"], "Successful CLI did not retain its immutable record")
            self.guard()
            return values
        except BaseException as error:
            item["failure"] = f"{type(error).__name__}: {error}"
            raise
        finally:
            # command() has already joined its owned process even if logging failed.
            # Preserve nonzero business output as evidence; never convert it to success.
            log = self.runner.report / f"command-{index:03d}.log"
            try:
                if log.exists():
                    item["log_sha256"] = self.hash(log)
                    if "business" not in item:
                        try:
                            item["business"] = self.parse(self.w.regular_bytes(log, 2 * 1024**2).decode("utf-8"))
                        except Exception as parse_error:
                            item["business_parse_error"] = str(parse_error)
                item["journal_sha256"] = self.capture_records(run)
                if "--output" in options:
                    output = Path(options[options.index("--output") + 1])
                    if output.exists():
                        item["output"] = {"path": str(output), "bytes": output.stat().st_size,
                                          "sha256": self.hash(output)}
                item["process"] = self.runner.commands[index] if index < len(self.runner.commands) else None
                self.save(f"step-{index:03d}-observed.json", item)
            except Exception as report_error:
                print(f"Evidence write failed after owned child join: {report_error}", file=sys.stderr)
                # A reporting failure is a phase failure, including after exit zero.
                raise

    def checked(self, **extra):
        item = self.steps[-1]
        item.update(extra, checks_complete=True)
        self.save(f"step-{item['index']:03d}-checked.json", item)

    def one(self, action, run, *options):
        values = self.invoke(action, run, *options)
        require(len(values) == 1, f"Expected exactly one {action} JSON object")
        value = values[0]
        if action.endswith("repair") or action in ("close-repair-debt", "repair-missing", "prepare-repair-missing"):
            eq(value, "failure", None)
        else:
            eq(value, "error_code", 0)
        return value

    def session(self, name, shard):
        run = self.runs / (name + "-session")
        value = self.one("create", run, "--path", f"/ec-lab/{self.label}-{name}",
                         "--shard-bytes", shard, "--rights", "read-write")
        eq(value, "session_state", 1)
        eq(value, "shard_bytes", shard)
        fixed = identity(value, SESSION)
        self.checked(session_identity=fixed)
        replay = self.one("resume-open", run)
        eq(replay, "session_state", 1)
        require(identity(replay, SESSION) == fixed, "Open replay changed identity")
        self.checked(session_identity=fixed)
        return run, fixed

    def close(self, session, fixed):
        for _ in range(2):  # Second close is explicit SAME-ID terminal replay, never a failure retry.
            value = self.one("close", session)
            eq(value, "session_state", 3)
            require(identity(value, SESSION) == fixed, "Close changed session identity")
            self.checked(session_identity=fixed, closed=True)

    def complete_write(self, value, size):
        for key in ("logical_closed", "logical_complete", "all_cleanup_complete"):
            eq(value, key, True)
        eq(value, "error_code", 0)
        require(decimal(value, "confirmed_prefix_decimal") == size and
                decimal(value, "revalidated_prefix_decimal") == size, "Write prefix not fully revalidated")

    def write(self, name, session, offset, path, data, replay=False):
        run = self.runs / name
        actions = (("pwrite", ("--session", session, "--offset", offset, "--input", path)),)
        if replay:
            actions += (("resume", ()),)
        fixed = None
        for action, options in actions:
            values = self.invoke(action, run, *options)
            require(len(values) == 2, "Pwrite must emit its journal and outcome")
            show, value = values
            eq(show, "error_code", 0)
            eq(value, "observed", True)
            current = identity(show, ("client_namespace", "session", "operation", "offset_decimal", "length_decimal"))
            require(decimal(show, "offset_decimal") == offset and decimal(show, "length_decimal") == len(data),
                    "Write extent differs")
            require(fixed is None or current == fixed, "Pwrite replay changed original operation")
            fixed = current
            self.complete_write(value, len(data))
            self.checked(write_identity=fixed)

    def readback(self, session, expected, name):
        self.read_index += 1
        run = self.runs / f"read-{self.read_index:02d}-{name}"
        output = self.outputs / (run.name + ".bin")
        value = self.one("read", run, "--session", session, "--offset", 0,
                         "--length", len(expected) + 1, "--output", output)
        eq(value, "data_ready", True)
        eq(value, "all_cleanup_complete", False)
        require(decimal(value, "readable_length_decimal") == len(expected), "Read length/EOF differs")
        actual = self.w.regular_bytes(output, len(expected) + 1)
        require(actual == expected, "Readback differs byte-for-byte; retain output and original range")
        fixed_range = identity(value, ("range",))
        self.checked(byte_equal=True, eof_checked=True, output=str(output), bytes=len(actual),
                     output_sha256=hashlib.sha256(actual).hexdigest(),
                     expected_sha256=hashlib.sha256(expected).hexdigest())
        released = self.one("release-read", run)
        eq(released, "all_cleanup_complete", True)
        require(identity(released, ("range",)) == fixed_range, "Release changed range")
        self.checked(remote_range_released=True)
        return run, fixed_range

    def export_read_bindings(self, run, fixed_range, session_id, shard, size):
        # Export the already verified Released snapshot. This command is local
        # metadata inspection, not twelve physical-fragment reads or new pins.
        output = self.outputs / (run.name + "-allocations.json")
        values = self.invoke("export-read-allocations", run, "--output", output)
        require(len(values) == 1, "Expected one local snapshot export receipt")
        eq(values[0], "kind", "ec_tree_read_allocations_exported")
        eq(values[0], "network_io_performed", False)
        self.input_locks[str(output)] = self.hash(output)
        value = self.w.load_json(output)
        for key, wanted in (("schema", 1), ("kind", "ec_tree_read_allocations"),
                            ("scope", "captured_read_snapshot"), ("metadata_observation_only", True),
                            ("gc_authorized", False), ("network_io_performed", False), ("shard_bytes", shard)):
            eq(value, key, wanted)
        require(value["object"] == {key: session_id[key] for key in ("inode_decimal", "incarnation")}
                and value["session"] == session_id["session"] and value["birth"] == session_id["birth"]
                and value["owner"]["client_namespace"] == session_id["client_namespace"],
                "Snapshot changed object, session or owner")
        require(identity(value, ("range",)) == fixed_range, "Export changed the verified read range")
        eq(value["journal"], "snapshot_state", "released")
        require(value["journal"]["record_sha256"] == self.records[str(run / "record.data")],
                "Export does not name the immutable read record")
        count = (size + 10 * shard - 1) // (10 * shard)
        require(value["selection"] == {"offset_decimal": "0", "requested_length_decimal": str(size + 1),
                                      "readable_length_decimal": str(size), "stripe_count": count}
                and decimal(value["root"], "visible_length_decimal") == size,
                "Snapshot does not cover the verified complete file")
        require(len(value["slots"]) == len(value["revisions"]) == count, "Incomplete Data snapshot")
        allocations = set()
        for stripe, row in enumerate(value["revisions"]):
            require(decimal(row, "stripe_decimal") == stripe and decimal(row, "generation_decimal") > 0
                    and decimal(row, "revision_decimal") > 0
                    and decimal(row, "logical_length_decimal") == min(10 * shard, size - stripe * 10 * shard),
                    "Unexpected revision geometry")
            require(value["slots"][stripe] == {"kind": "data", "stripe_decimal": str(stripe),
                                                "revision_decimal": row["revision_decimal"]},
                    "Snapshot slot differs from its revision")
            require(all(type(row.get(key)) is str and re.fullmatch(r"[0-9a-f]{64}", row[key])
                        for key in ("content_sha256", "endpoint_set_sha256")), "Invalid snapshot digest")
            require(len(row["allocations"]) == len(row["endpoints"]) == 12,
                    "Every Data revision requires twelve complete bindings")
            for index, (allocation, endpoint) in enumerate(zip(row["allocations"], row["endpoints"])):
                require(set(allocation) == {"version", "object", "stripe_decimal", "generation_decimal",
                                            "shard", "allocation"}
                        and set(endpoint) == {"shard", "origin_operation", "node_decimal", "chain_decimal",
                                              "target_decimal", "engine_uuid", "target_incarnation"},
                        "Incomplete physical allocation binding")
                eq(allocation, "version", 1)
                eq(allocation, "shard", index)
                eq(endpoint, "shard", index)
                require(allocation["object"] == session_id["incarnation"]
                        and allocation["stripe_decimal"] == row["stripe_decimal"]
                        and allocation["generation_decimal"] == row["generation_decimal"],
                        "Allocation identity differs from revision")
                for token in (allocation["allocation"], endpoint["origin_operation"],
                              endpoint["engine_uuid"], endpoint["target_incarnation"]):
                    require(type(token) is str and str(uuid.UUID(token)) == token and uuid.UUID(token).int != 0,
                            "Invalid physical binding UUID")
                require(all(decimal(endpoint, key) > 0 for key in ("node_decimal", "chain_decimal", "target_decimal")),
                        "Invalid physical placement")
                require(allocation["allocation"] not in allocations, "Repeated allocation in read snapshot")
                allocations.add(allocation["allocation"])
        self.checked(local_snapshot_export=True, snapshot_state="released", output=str(output),
                     output_sha256=self.hash(output), physical_fragment_readback_claimed=False)
        return value

    def repair_snapshot(self, session, session_id, shard, payload, name):
        run, fixed_range = self.readback(session, payload, name)
        return self.export_read_bindings(run, fixed_range, session_id, shard, len(payload))

    @staticmethod
    def repair_source(value, session_id, before):
        fixed = identity(value, REPAIR)
        require(all(fixed[key] == session_id[key] for key in
                    ("client_namespace", "inode_decimal", "incarnation", "session")),
                "Repair changed its accepted session")
        require(fixed["cluster"] == before["cluster"] and fixed["captured_root"] == before["root"]["node"]
                and fixed["captured_sequence_decimal"] == before["root"]["sequence_decimal"]
                and fixed["captured_epoch_decimal"] == before["root"]["epoch_decimal"],
                "Repair did not capture the verified source root")
        return fixed

    @staticmethod
    def repair_bindings(before, after, child, replaced):
        # The fixture has one writer. Repair, resume and query together must
        # publish exactly one new root, without changing the file epoch.
        require(before["cluster"] == after["cluster"] and before["owner"] == after["owner"]
                and before["root"]["node"] != after["root"]["node"]
                and before["root"]["epoch_decimal"] == after["root"]["epoch_decimal"]
                and decimal(after["root"], "sequence_decimal") == decimal(before["root"], "sequence_decimal") + 1,
                "Expected a single new root for the same owner and epoch")
        require(before["revisions"][1:] == after["revisions"][1:], "Repair changed another stripe")
        old, new = before["revisions"][0], after["revisions"][0]
        require(all(old[key] == new[key] for key in ("stripe_decimal", "generation_decimal",
                                                     "logical_length_decimal", "content_sha256"))
                and decimal(new, "revision_decimal") > decimal(old, "revision_decimal"),
                "Repair changed logical content or failed to advance the revision")
        old_allocations = {item["allocation"] for row in before["revisions"] for item in row["allocations"]}
        inherited, replacements = [], []
        for index in range(12):
            old_id, new_id = old["allocations"][index], new["allocations"][index]
            old_endpoint, new_endpoint = old["endpoints"][index], new["endpoints"][index]
            if index in replaced:
                require(new_id["allocation"] not in old_allocations
                        and {k: v for k, v in new_id.items() if k != "allocation"} ==
                            {k: v for k, v in old_id.items() if k != "allocation"}
                        and new_endpoint["origin_operation"] == child,
                        "Replacement did not receive a fresh allocation owned by the original repair child")
                replacements.append(index)
            else:
                require(new_id == old_id and new_endpoint == old_endpoint,
                        "Healthy allocation or its complete physical endpoint changed")
                inherited.append(index)
        return inherited, replacements

    @staticmethod
    def missing_repair_metrics(value):
        eq(value, "telemetry_unavailable", False)
        metrics = value.get("metrics")
        require(type(metrics) is dict, "Real resume telemetry is required")
        eq(metrics, "schema", 1)
        eq(metrics, "scope", "this_call")
        for key in ("overflow", "clock_anomaly", "deadline_expired", "cancellation_requested"):
            eq(metrics, key, False)
        zero = ("entered_decimal", "finished_decimal", "succeeded_decimal", "active_decimal",
                "api_invocations_decimal", "submitted_payload_bytes_decimal", "validated_returned_payload_bytes_decimal")
        for name in ("healthy_copy", "copy_read", "copy_begin", "copy_reconcile", "copy_append", "copy_seal"):
            require(all(decimal(metrics["points"][name], key) == 0 for key in zero),
                    "Shared repair entered the healthy-copy path")
        rpc = metrics["storage_rpc"]
        eq(rpc, "schema", 1)
        eq(rpc, "coverage", "controlled_client_to_storage_first_hop")
        eq(rpc, "overflow", False)
        eq(rpc, "clock_anomaly", False)
        eq(rpc["by_phase"], "schema", 1)
        required = {"read_block", "begin_stage", "append_stage", "query_stage", "reconcile_stage",
                    "seal_stage", "helper", "helper_direct"}
        for name in ("selected_repair", "healthy_copy"):
            phase = rpc["by_phase"][name]
            eq(phase, "overflow", False)
            eq(phase, "clock_anomaly", False)
            require(set(phase["methods"]) in (required, required | {"helper_clock_prepare"}),
                    "Incomplete phase RPC observations")
        healthy = rpc["by_phase"]["healthy_copy"]["methods"]
        for method in healthy.values():
            require(all(decimal(method, key) == 0 for key in
                        ("frame_entered_decimal", "frame_finished_decimal", "frame_active_decimal",
                         "messenger_invocations_decimal", "request_frame_bytes_decimal", "response_frame_bytes_decimal")),
                    "Healthy-copy RPC or encoded-frame bytes were observed")
        selected = rpc["by_phase"]["selected_repair"]["methods"]
        counts = {}
        for method in ("helper_direct", "seal_stage"):
            row = selected[method]
            entered = decimal(row, "frame_entered_decimal")
            require(entered >= 2 and decimal(row, "frame_finished_decimal") == entered
                    and decimal(row, "frame_active_decimal") == 0
                    and decimal(row, "messenger_invocations_decimal") >= 2,
                    "Missing completed real direct-repair RPC observations")
            counts[method] = {key: decimal(row, key) for key in
                              ("frame_entered_decimal", "messenger_invocations_decimal", "frame_finished_decimal")}
        return {"healthy_copy_api_invocations": 0, "healthy_copy_rpc_frames": 0,
                "selected_repair_first_hop": counts,
                "counter_scope": "observed client calls/frames; not network retry or helper downstream counts"}

    def repair_missing_shared(self, session, session_id, shard, payload):
        before = self.repair_snapshot(session, session_id, shard, payload, "missing-direct-before")
        run = self.runs / "missing-direct-0-11"
        sources = tuple(range(1, 11))
        # The upper-level missing-only entry chooses its default. Do not pass a
        # layout override; the native command remains mode4-prepare-repair.
        prepared = self.one("prepare-repair-missing", run, "--session", session, "--stripe", 0,
                            "--targets", "0,11", "--sources", ",".join(map(str, sources)),
                            "--strategy", "helper", "--delivery", "direct", "--window", 2)
        eq(prepared, "schema", 1)
        eq(prepared, "command", "mode4-prepare-repair")
        eq(prepared, "state", "Missing")
        for key in ("observed", "published", "revalidated", "output_drained", "source_released",
                    "output_closing", "all_cleanup_complete"):
            eq(prepared, key, False)
        fixed = self.repair_source(prepared, session_id, before)
        frozen_record = dict(self.steps[-1]["journal_sha256"])
        prepare_index = len(self.runner.commands) - 1

        def selection(value):
            require(identity(value, REPAIR) == fixed, "Missing-only repair changed its fixed identities")
            for key, wanted in (("repair_layout", "shared"), ("strategy", "helper"), ("delivery", "direct"),
                                ("window", 2), ("source_order", list(sources))):
                eq(value, key, wanted)
            require(decimal(value, "stripe_decimal") == 0 and decimal(value, "replacement_mask_decimal") == 2049,
                    "Missing-only repair changed its two targets")
            require(self.steps[-1]["journal_sha256"] == frozen_record, "Immutable repair journal changed")

        selection(prepared)
        self.checked(repair_identity=fixed, missing_only_default="shared", prepare_only=True,
                     physical_fault_injected=False)
        completed = self.one("resume-repair", run, "--metrics")
        self.repair_state(completed)
        eq(completed, "command", "mode4-resume-repair")
        selection(completed)
        counts = self.missing_repair_metrics(completed)
        require(len(self.runner.commands) == prepare_index + 2 and self.runner.child is None,
                "Prepare/resume must be separate joined command invocations")
        for command in self.runner.commands[prepare_index:]:
            eq(command, "process_started", True)
            eq(command, "process_exited", True)
            eq(command, "returncode", 0)
        self.checked(repair_identity=fixed, separate_prepare_resume_processes=True, real_metrics=counts)
        for action in ("query-repair", "close-repair-debt"):
            value = self.one(action, run)
            self.repair_state(value)
            eq(value, "command", "mode4-" + action)
            selection(value)
            if action == "query-repair":
                eq(value, "journal_data_complete", True)
            else:
                eq(value, "source_released", True)
                eq(value, "all_cleanup_complete", True)
            self.checked(repair_identity=fixed, remote_source_released=value["source_released"])
        after = self.repair_snapshot(session, session_id, shard, payload, "missing-direct-after")
        inherited, replacements = self.repair_bindings(before, after, fixed["child"], (0, 11))
        require(inherited == list(range(1, 11)) and replacements == [0, 11], "Unexpected binding delta")
        self.save("missing-direct-binding-check.json", {
            "repair_identity": fixed, "layout": "shared", "inherited_shards": inherited,
            "replacement_shards": replacements, "before": before, "after": after, "real_metrics": counts,
            "file_readback_byte_equal": True, "physical_fault_injected": False,
            "physical_fragment_readback_performed": False,
            "separate_native_fragment_oracle":
                "TestEcFileNativeRepair.SharedHelperDirectPublishesTwoReplacements; not executed by this CLI case"})

    def truncate(self, name, session, length):
        run = self.runs / name
        operation = None

        def advance(action, *options):
            values = self.invoke(action, run, *options, truncate_context=(operation, length))
            require(len(values) == 1, "Truncate must emit exactly one JSON object")
            value = truncate_value(values[0], operation, length)
            code = self.runner.commands[-1]["returncode"]
            require(type(code) is int and code == (0 if value["published"] else 1),
                    "Truncate exit/state mismatch")
            self.checked(truncate_identity={"operation": value["operation"]},
                         terminal_published=value["published"], accepted_pending=not value["published"],
                         original_exitcode=code)
            return value

        value = advance("truncate", "--session", session, "--length", length)
        operation = value["operation"]
        if not value["published"]:
            # Query observes the SAME original journal; exit0 alone is not publication.
            value = self.one("query-truncate", run)
            truncate_value(value, operation, length)
            self.checked(same_identity_query=True, truncate_identity={"operation": operation},
                         terminal_published=value["published"])
            # The window bounds starting up to 64 new advances after the query.
            # A started CLI uses its configured deadline and always joins naturally;
            # this is not a 60s wall-clock bound on command/cleanup completion.
            until = time.monotonic() + 60
            for _ in range(64):
                if value["published"]:
                    break
                require(time.monotonic() < until, "Truncate start window exhausted; retain original run")
                value = advance("resume-truncate")
                if not value["published"]:
                    time.sleep(min(0.1, max(0, until - time.monotonic())))
            require(value["published"], "Truncate remains Planned after 64 continuations; retain original run")

        # Terminal replay and remote debt cleanup are strict exit0 commands.
        for action in ("resume-truncate", "close-truncate-debt"):
            replay = self.one(action, run)
            truncate_value(replay, operation, length)
            eq(replay, "published", True)
            if action == "close-truncate-debt":
                eq(replay, "all_cleanup_complete", True)
            self.checked(truncate_identity={"operation": operation}, terminal_replay=action == "resume-truncate",
                         remote_debt_released=action == "close-truncate-debt")

    def basic(self):
        shard = 65536
        capacity = 10 * shard
        session, fixed = self.session("basic", shard)
        path, payload = self.input("cross-stripe", 2 * shard + 31)
        offset = capacity - 17
        expected = bytes(offset) + payload
        self.write("hole-write", session, offset, path, payload, replay=True)
        self.readback(session, expected, "hole-cross-stripe")
        # First cut inside the Data tail, then at an exact stripe boundary.
        for name, length in (("tail-cut", capacity + 13), ("boundary-cut", capacity)):
            self.truncate(name, session, length)
            expected = expected[:length]
            self.readback(session, expected, name)
        extended = 2 * capacity + 23
        self.truncate("zero-extend", session, extended)
        expected += bytes(extended - len(expected))
        self.readback(session, expected, "no-old-byte-revival")
        suffix_path, suffix = self.input("append-suffix", 65543)
        append_run = self.runs / "append"
        for action, options in (("append", ("--session", session, "--input", suffix_path)), ("resume-append", ())):
            value = self.one(action, append_run, *options)
            require(decimal(value, "accepted_offset_decimal") == len(expected), "Append did not accept exact old EOF")
            self.complete_write(value, len(suffix))
            self.checked(accepted_offset=len(expected), prefix_bytes=len(suffix))
        expected += suffix
        sync = self.runs / "fsync"
        original = None
        for action, options in (("fsync", ("--session", session)), ("resume-fsync", ())):
            value = self.one(action, sync, *options)
            eq(value, "synced", True)
            eq(value, "durability_contract", 1)
            require(decimal(value, "length_decimal") == len(expected), "Fsync length differs")
            current = identity(value, ("request", "root_sequence_decimal", "length_decimal"))
            require(original is None or current == original, "Historical fsync replay changed barrier")
            original = current
            self.checked(durable_barrier=current)
        self.readback(session, expected, "append-replay-once")
        self.close(session, fixed)

    def repair_full(self, session, session_id, shard, payload, before, strategy, count):
        # Exercise the general command with no layout override. The erasure
        # mask selects the reconstruction work, not the number of new bindings.
        name = f"{strategy}-repair-{count}"
        run = self.runs / name
        sources = list(range(count, count + 10))
        completed = self.one("repair", run, "--session", session, "--stripe", 0,
                             "--targets", "0" if count == 1 else "0,1", "--sources", ",".join(map(str, sources)),
                             "--strategy", strategy, "--window", 2)
        require(not any(arg.split("=", 1)[0] == "--config.repair_layout" for arg in self.steps[-1]["argv"]),
                "Default repair unexpectedly supplied a layout override")
        fixed = self.repair_source(completed, session_id, before)
        frozen_record = dict(self.steps[-1]["journal_sha256"])

        def check(action, value):
            self.repair_state(value)
            eq(value, "command", "mode4-" + action)
            eq(value, "repair_layout", "full")
            eq(value, "delivery", "return")
            eq(value, "strategy", strategy)
            eq(value, "window", 2)
            eq(value, "source_order", sources)
            require(all(type(item) is int for item in value["source_order"]), "Non-integer repair source")
            require(decimal(value, "stripe_decimal") == 0 and
                    decimal(value, "replacement_mask_decimal") == (1 << count) - 1, "Repair selection differs")
            require(identity(value, REPAIR) == fixed, "Repair replay changed accepted identity")
            require(self.steps[-1]["journal_sha256"] == frozen_record, "Immutable repair journal changed")
            if action == "query-repair":
                eq(value, "journal_data_complete", True)
            if action == "close-repair-debt":
                eq(value, "source_released", True)
                eq(value, "all_cleanup_complete", True)
            self.checked(repair_identity=fixed, default_layout="full", physical_fault_injected=False,
                         remote_source_released=value["source_released"])

        check("repair", completed)
        for action in ("resume-repair", "query-repair"):
            check(action, self.one(action, run))
        after = self.repair_snapshot(session, session_id, shard, payload, f"{strategy}-after-{count}")
        inherited, replacements = self.repair_bindings(before, after, fixed["child"], range(12))
        check("close-repair-debt", self.one("close-repair-debt", run))
        self.save(name + "-binding-check.json", {
            "repair_identity": fixed, "layout": "full", "inherited_shards": inherited,
            "replacement_shards": replacements, "before": before, "after": after,
            "file_readback_byte_equal": True, "physical_fault_injected": False,
            "physical_fragment_readback_performed": False})
        return after

    def repair(self):
        shard = 131072  # Two 64 KiB blocks per shard exercise a nontrivial window.
        path, payload = self.input("repair-shared", 10 * shard + 257)
        for strategy in ("central", "pipeline", "helper"):
            session, session_id = self.session("repair-" + strategy, shard)
            self.write(strategy + "-initial", session, 0, path, payload)
            before = self.repair_snapshot(session, session_id, shard, payload, strategy + "-initial")
            for count in (1, 2):
                before = self.repair_full(session, session_id, shard, payload, before, strategy, count)
            if strategy == "helper":
                self.repair_missing_shared(session, session_id, shard, payload)
            self.close(session, session_id)

    @staticmethod
    def repair_state(value):
        eq(value, "schema", 1)
        for key in ("observed", "published", "output_drained", "revalidated"):
            eq(value, key, True)
        eq(value, "state", "Published")
        eq(value, "failure", None)
        for key in ("source_released", "output_closing", "all_cleanup_complete"):
            require(type(value.get(key)) is bool, f"Missing explicit repair {key}")
        require(value["all_cleanup_complete"] == (value["output_drained"] and value["source_released"]),
                "Repair cleanup summary disagrees with its two debts")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--label", required=True, help="new ASCII label; failed labels are never overwritten")
    p.add_argument("phase", choices=("basic", "repair"))
    args = p.parse_args()
    require(sys.platform == "linux", "Actual acceptance requires Linux; no Windows/WSL launch is performed here")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", args.label) is not None, "Invalid label")
    require(args.root.is_absolute(), "Root must be absolute")
    scripts = args.root / "scripts"
    w = module(scripts / "experiment-runner.py", "mode4_acceptance_runner")
    transport = module(scripts / "ack-service-acceptance.py", "mode4_acceptance_commands")
    wrapper = module(scripts / "file-command.py", "mode4_acceptance_file_command")
    root = w.private_directory(args.root)
    manifest = w.load_json(root / "cluster.json")
    require(manifest.get("root") == str(root) and manifest.get("file_api") is True, "Requires an existing file-api root")
    parent = w.private_directory(root / "client/file-cli-acceptance", create=True)
    label = w.private_directory(parent / args.label, create=True)
    folder = label / args.phase
    require(not folder.exists(), "Phase already exists; preserve it and use original native run commands to recover")
    folder.mkdir(mode=0o700)
    runner = w.Runner(root, config=root / "client/file-client.toml", report=folder / "report")
    a = Acceptance(w, transport, wrapper, runner, folder, args.label, args.phase)
    success = False
    failure = None
    try:
        with runner.signal_scope():
            lock_paths = [Path(__file__).resolve(), root / "bin/ec_file_cli", root / "client/file-client.toml",
                          root / "cluster.json", scripts / "experiment-runner.py", scripts / "ack-service-acceptance.py",
                          scripts / "file-command.py"]
            a.locks = {str(path): a.hash(path) for path in lock_paths}
            a.binary_identity = a.file_identity(a.binary)
            a.save("plan.json", {"schema": 1, "root": str(root), "label": args.label, "phase": args.phase,
                                 "source_sha256": a.locks, "run_parent": str(a.runs),
                                 "binary_file_identity": a.binary_identity,
                                 "physical_fault_injected": False, "performance_measurement": False,
                                 "remote_directory_precondition": "/ec-lab owned by configured authenticated user",
                                 "failure_policy": "stop on error; only valid Planned truncate may continue same run",
                                 "truncate_continuation": {"max_resumes": 64, "start_window_seconds": 60,
                                                           "command_deadline": "existing CLI config; natural join",
                                                           "wall_clock_bound_claimed": False}})
            getattr(a, args.phase)()
            a.guard()
            require(a.hash(a.binary) == a.locks[str(a.binary)], "Final binary SHA differs from phase start")
            success = True
    except BaseException as error:
        failure = f"{type(error).__name__}: {error}"
        print(f"Acceptance stopped: {failure}; original runs: {a.runs}", file=sys.stderr)
    finally:
        require(runner.child is None, "Owned command has not joined; cannot report completion")
        a.save("result.json", {"schema": 1, "phase": args.phase, "success": success, "failure": failure,
                               "commands": runner.commands, "steps": a.steps, "journal_sha256": a.records,
                               "all_owned_children_joined": all(not c.get("process_started") or c.get("process_exited")
                                                                for c in runner.commands),
                               "services_started_or_stopped": False, "physical_fault_injected": False,
                               "concurrent_append_linearizability_tested": False, "performance_validated": False})
    print(str(runner.report / "result.json"))
    return 0 if success else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"Acceptance could not complete: {error}", file=sys.stderr)
        sys.exit(1)

"""Register, advance or settle a durable native stripe on this host."""
import argparse
import json
from pathlib import Path
import sys

if __package__:
    from .native_queue import is_stripe_policy, open_queue, validate_dispatch_geometry, validate_dispatch_source
    from .recover_accepted_repair import RequestStream, native, read_json
else:
    from native_queue import is_stripe_policy, open_queue, validate_dispatch_geometry, validate_dispatch_source
    from recover_accepted_repair import RequestStream, native, read_json


def _exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _resume_options(args, expected):
    # Local execution choices only. Never change the journal's strategy,
    # source order, replacement mask or window after a queue decision.
    strategy = expected["strategy"]
    direct = strategy == "helper" and expected["delivery"] == "direct"
    fields = {}
    if getattr(args, "reuse_confirmed_prefix", False) and (strategy == "pipeline" or direct):
        fields["repair_reuse_prefix"] = "true"
    if (getattr(args, "verified_padding", False) and expected.get("repair_layout") == "shared"
            and strategy in ("pipeline", "central")):
        fields["verified_padding"] = "true"
    order = getattr(args, "client_read_order", None)
    if strategy == "pipeline" and order:
        fields["repair_client_read_order"] = order
    return fields


def step(args):
    cfg = read_json(args.registration)
    if not is_stripe_policy(cfg):
        raise ValueError("expected a stripe policy")
    for job in cfg["jobs"].values():
        for key in ("run_dir", "session_run_dir", "source_export"):
            path = Path(job[key])
            if not path.is_absolute() or path.resolve() != path:
                raise ValueError("expected a canonical absolute path for " + key)
        if args.initialize:
            validate_dispatch_geometry(job)
            if _exists(Path(job["run_dir"])):
                raise ValueError("a new registration requires unused SDK journals")

    cleanup = args.list_cleanup or args.settle is not None
    with open_queue(args.database, cfg, create=args.initialize, cleanup_only=cleanup) as queue:
        if args.initialize:
            if queue.db.execute("SELECT 1 FROM actions LIMIT 1").fetchone():
                raise ValueError("batch has already started")
            return "registered", None
        if args.list_cleanup:
            return "cleanup-list", queue.pending_cleanup()

        def query(run):
            return native(args, run, "mode4-query-repair")

        if args.settle is not None:
            state = queue.settle(args.settle, query=query,
                                 close=lambda run: native(args, run, "mode4-close-repair-debt"))
            return state, args.settle

        stream = RequestStream(queue, args.arrivals)
        if args.inspect_reservation is not None:
            index = args.inspect_reservation
            if str(index) not in cfg["jobs"]:
                raise ValueError("unknown stripe reservation")
            original = Path(cfg["jobs"][str(index)]["source_export"])
            state = queue.inspect_reservation(index, query=query,
                                              snapshots=lambda: (read_json(original), read_json(args.current)),
                                              clock=stream.receipt_time, arrivals=stream.arrivals)
            return state, index

        def prepare(_, job, recovering=False):
            run = job["run_dir"]
            table = read_json(Path(job["source_export"]))
            validate_dispatch_geometry(job)
            validate_dispatch_source(job, table)
            if _exists(Path(run)):
                if not recovering:
                    raise ValueError("refusing to replace an existing native journal")
                receipt = query(run)
            else:
                expected = job["expect"]
                fields = dict(session_run_dir=job["session_run_dir"], repair_stripe_decimal=expected["stripe_decimal"],
                              repair_mask_decimal=expected["replacement_mask_decimal"], repair_mode=expected["strategy"],
                              repair_window_decimal=expected["window"], repair_layout=expected.get("repair_layout", "full"),
                              repair_source_order=",".join(map(str, expected["source_order"])))
                if expected["strategy"] == "helper":
                    fields["repair_delivery"] = expected["delivery"]
                receipt = native(args, run, "mode4-prepare-repair", **fields)
            return (receipt, table) if receipt is not None else None

        # open_queue requires a distinct canonical run directory for every job.
        jobs = {job["run_dir"]: job["expect"] for job in queue.config["jobs"].values()}

        def resume(run):
            return native(args, run, "mode4-resume-repair", **_resume_options(args, jobs[run]))

        return queue.drive_once(prepare=prepare, recover_prepared=lambda i, job: prepare(i, job, True),
                                query=query, resume=resume,
                                clock=stream.receipt_time, arrivals=stream.arrivals)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--initialize", action="store_true", help="register only, before preparing any SDK journals")
    action.add_argument("--list-cleanup", action="store_true", help="list terminal entries without a cleanup receipt")
    action.add_argument("--settle", type=int, metavar="FILE", help="close and verify one terminal entry")
    action.add_argument("--inspect-reservation", type=int, metavar="FILE",
                        help="check an unsubmitted journal after a concurrent root change, without resuming")
    parser.add_argument("--current", type=Path, help="independent active export at the prepared root")
    parser.add_argument("--registration", required=True, type=Path,
                        help="stripe JSON with session_run_dir and active source_export paths per job")
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--arrivals", type=Path, help="durable array of [monotonic_ns, path] from start")
    parser.add_argument("--file-cli", type=Path, help="native ec_file_cli executable")
    parser.add_argument("--client-config", type=Path)
    options = parser.add_argument_group("transfer options for eligible jobs in this dispatch only")
    options.add_argument("--reuse-confirmed-prefix", action="store_true",
                         help="reuse reconciled blocks on client pipelines and direct helper deliveries")
    options.add_argument("--verified-padding", action="store_true",
                         help="verify known zeros locally on shared central or pipeline repairs")
    options.add_argument("--client-read-order", choices=("plan", "staggered", "block-first"),
                         help="source scheduling for client pipelines, preserving the original plan")
    args = parser.parse_args()
    if ((args.reuse_confirmed_prefix or args.verified_padding or args.client_read_order)
            and (args.initialize or args.list_cleanup or args.settle is not None or args.inspect_reservation is not None)):
        parser.error("transfer options require a dispatch")
    if (args.inspect_reservation is None) != (args.current is None):
        parser.error("--inspect-reservation and --current are required together")
    if not args.initialize and not args.list_cleanup:
        if not args.file_cli or not args.client_config:
            parser.error("native operation requires --file-cli and --client-config")
        if args.settle is None and not args.arrivals:
            parser.error("dispatch requires --arrivals")
    status, value = step(args)
    field = "files" if args.list_cleanup else "file"
    print(json.dumps({"status": status, field: value}))
    return 0 if status in ("registered", "Published", "finished", "finished-with-superseded",
                            "settled", "cleanup-list", "bound", "Superseded") else 1


if __name__ == "__main__":
    sys.exit(main())

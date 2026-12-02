"""Register or dispatch individual 10+2 source-selection cases on the R102 field runtime."""
import argparse
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import ipaddress
from itertools import combinations
import json
from pathlib import Path
import sys
import tempfile

FROZEN_CASES = "6a5df0fca7dc43c47233f17ddb6b4c3c8be55ca5e2c428ec99bd7ea1aaf73153"
RUNTIME = "f644a8d07b84505366f15e69b2cfc67ab655537b7b1b75eb43f531e175a5929f"
INPUT = "eb52c9a90fa01718e716e1653f47a7f8b6c583a150e19e8b2551cb6c9d4b0bf8"
DRIVER = Path(__file__).resolve().parents[1] / "multihost/cases.py"
HELPER_FILES = ("multihost/case_client.py", "multihost/deploy.py", "multihost/deploy_node.py",
                "multihost/inventory.py", "multihost/remote.py", "cluster/generate.py",
                "cluster/native_v2_config.py")
HELPERS = "15d853f47b88746aef22fefa6a79ce9a362da52a08e84a016e9a59acfc8241e9"
MODES = ("central", "pipeline", "helper-return", "helper-direct")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def write(path, obj):
    with path.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(obj, stream, indent=2)
        stream.write("\n")


def configurations():
    slots = range(12)
    for k in (1, 2):
        for lost in combinations(slots, k):
            survivors = [n for n in slots if n not in lost]
            for omit in survivors if k == 1 else [None]:
                sources = [n for n in survivors if n != omit]
                label = "-".join(f"{n:02}" for n in lost)
                if omit is not None:
                    label += f"-omit-{omit:02}"
                for mode in MODES:
                    yield f"lost-{label}-{mode}", dict(lost=lost, omitted=omit, mode=mode, sources=sources)


def environment(args):
    kit = args.kit.resolve()
    original = kit / "source/scripts/ec/multihost"
    site = args.prepared.resolve() / "site.json"
    intake = site.with_name("intake.json")
    obj = read(intake)
    require(obj["schema"] == "3fs-ec/field-intake/1" and
            digest(site) == obj["files"]["site.json"], "different site or missing field registration")
    require(digest(kit / "runtime/runtime.lock.json") == obj["runtime_lock_sha256"] == RUNTIME, "wrong runtime")
    require(digest(original / "cases.py") == FROZEN_CASES, "wrong original managed case driver")
    files = b"".join(name.encode() + b"\0" + bytes.fromhex(digest(original.parent / name))
                     for name in sorted(HELPER_FILES))
    require(hashlib.sha256(files).hexdigest() == HELPERS, "different field helpers")
    payload = kit / "data/fixtures/full-two.bin"
    require(digest(payload) == obj["fixture_sha256"] == INPUT, "different registered input")
    sys.path.insert(0, str(original))
    spec = importlib.util.spec_from_file_location("source_choice_native_cases", DRIVER)
    cases = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cases)
    # Only source selection changes. Upload the original worker and use the deployed runtime.
    cases.HERE = original
    signature = dict(site=digest(site), intake=digest(intake), runtime=RUNTIME, input=INPUT,
                     driver=digest(DRIVER), helpers=HELPERS, registration_tool=digest(Path(__file__)))
    return cases, site, payload, signature


def native_args(action, site, payload, conf, destination):
    argv = [action, "--inventory", str(site), "--input", str(payload), "--out", str(destination),
            "--strategy", conf["mode"], "--failed-shards", ",".join(map(str, conf["lost"])),
            "--source-order", ",".join(map(str, conf["sources"])), "--window", "2", "--shard-bytes", "131072"]
    if conf["omitted"] is not None:
        argv.extend(["--omit-survivor", str(conf["omitted"])])
    return argv


def check_cell(plan, conf):
    cell, = plan["cells"]
    require(plan["input"]["sha256"] == INPUT and plan["shard_bytes"] == 131072 and plan["foreground_reads"] == 0
            and cell["strategy"] == conf["mode"] and cell["window"] == 2 and cell["block"] == 0
            and cell["background"] == "repair" and cell["conflict_retries"] == 0
            and cell["failures"] == len(conf["lost"]) and cell["failed_shards"] == list(conf["lost"])
            and cell["source_order"] == conf["sources"] and cell.get("omit_survivor") == conf["omitted"],
            "registered and native configuration differ")


def register(args, cases, site, payload, signature):
    folder = args.registration
    folder.mkdir(mode=0o700)
    plans = {}
    for key, conf in configurations():
        directory = folder / key
        with redirect_stdout(io.StringIO()):
            cases.main(native_args("plan", site, payload, conf, directory))
        plan = directory / "plan.json"
        check_cell(read(plan), conf)
        plans[key] = digest(plan)
    require(len(plans) == 792, "coverage denominator")
    write(folder / "registry.json", dict(schema="3fs-ec/source-choice/1", pinned=signature, plans=plans,
                                         registered=len(plans), dispatched=0))
    print(f"Registered {len(plans)} native plans. Evidence: {folder / 'registry.json'}")


def selected(args, cases, site, payload, signature):
    registry = read(args.registration / "registry.json")
    plans = dict(configurations())
    require(registry["schema"] == "3fs-ec/source-choice/1" and registry["pinned"] == signature and
            set(registry["plans"]) == set(plans), "different tools, site, payload or registered coverage")
    require(args.case in plans, "unknown case; see registry.json")
    conf = plans[args.case]
    plan = args.registration / args.case / "plan.json"
    require(digest(plan) == registry["plans"][args.case], "selected plan changed")
    check_cell(read(plan), conf)
    if args.command == "show":
        print(json.dumps({"case": args.case, **conf, "native_plan_sha256": digest(plan)}, indent=2))
        return 0
    nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    require(not any(ipaddress.ip_address(h["ip"]) in n for h in read(site)["hosts"] for n in nets),
            "documentation-address site cannot dispatch")
    require(not args.out.exists() and args.out.parent.is_dir(), "a fresh output directory under an existing parent is required")
    with tempfile.TemporaryDirectory(dir=args.out.parent) as temp:
        preview = Path(temp) / "preview"
        with redirect_stdout(io.StringIO()):
            cases.main(native_args("plan", site, payload, conf, preview))
        require(digest(preview / "plan.json") == digest(plan), "live preflight plan differs from registration")
    lock = read(args.kit / "runtime/runtime.lock.json")
    outcome = cases.main(native_args("run", site, payload, conf, args.out),
                         expected_cli_sha256=lock["files"]["bin/ec_file_cli"]["sha256"])
    require(digest(args.out / "plan.json") == registry["plans"][args.case], "dispatched native plan differs")
    return outcome


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("register", "show", "run-one"):
        cmd = sub.add_parser(command)
        for path in ("kit", "prepared", "registration"):
            cmd.add_argument("--"+path, type=Path, required=True)
        if command != "register":
            cmd.add_argument("--case", required=True)
        if command == "run-one":
            cmd.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    values = environment(args)
    return register(args, *values) if args.command == "register" else selected(args, *values)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError) as exc:
        sys.exit(str(exc))

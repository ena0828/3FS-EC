"""Register a source-order contrast against an R104.2 case, or dispatch that exact native plan."""
import argparse
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

SELECTOR = "462edd269f916121af072384c97cab9887818a52f671d03c0a2d6018564a48d0"
DRIVER = "4ab7c3ce3df5e3330f914e3a905bf76535ae7b1db74cb9e2d2e0189b0405c1c7"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def provenance(args, key, order):
    path = args.choice / "scripts/ec/research/source_matrix.py"
    need(digest(path)==SELECTOR and digest(args.choice/"scripts/ec/multihost/cases.py")==DRIVER,
         "expected the R104.2 selection tool and native driver")
    spec = importlib.util.spec_from_file_location("field_source_matrix",path)
    selection = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(selection)
    cases,site,payload,signature = selection.environment(args)
    show = argparse.Namespace(command="show", registration=args.registration, case=key)
    with redirect_stdout(io.StringIO()):
        selection.selected(show,cases,site,payload,signature)
    conf = dict(selection.configurations())[key]
    need(len(conf["lost"])==1 and isinstance(order,list) and all(type(n) is int for n in order)
         and sorted(order)==conf["sources"], "order must permute this single-loss case's exact ten sources")
    conf["sources"] = order
    header = {"schema":"3fs-ec/ordered-repair-registration/1", "case":key, "source_order":order, "pinned":signature,
              "canonical_plan":digest(args.registration/key/"plan.json"), "order_tool":digest(Path(__file__))}
    return selection,cases,site,payload,conf,header


def execute(args):
    if args.action == "plan":
        key,order = args.case,[int(n) for n in args.order.split(",")]
    else:
        approved = json.loads((args.planned/"order.json").read_bytes())
        key,order = approved["case"],approved["source_order"]
    selection,cases,site,payload,conf,header = provenance(args,key,order)
    need(not args.out.exists() and args.out.parent.is_dir(), "choose a new output under an existing directory")
    def preview(folder):
        cases.main(selection.native_args("plan",site,payload,conf,folder))
        plan = folder/"plan.json"
        selection.check_cell(json.loads(plan.read_bytes()),conf)
        return digest(plan)
    if args.action == "plan":
        header["ordered_plan"] = preview(args.out)
        selection.write(args.out/"order.json",header)
        return 0
    docnets = tuple(map(ipaddress.ip_network,("192.0.2.0/24","198.51.100.0/24","203.0.113.0/24")))
    need(not any(ipaddress.ip_address(h["ip"]) in net for net in docnets
                 for h in json.loads(site.read_bytes())["hosts"]), "documentation-address site cannot dispatch")
    with TemporaryDirectory(dir=args.out.parent) as temporary:
        header["ordered_plan"] = preview(Path(temporary)/"preview")
    need(approved==header and digest(args.planned/"plan.json")==header["ordered_plan"],
         "registration, ordered plan or fresh preview differs")
    lock = json.loads((args.kit/"runtime/runtime.lock.json").read_bytes())
    status = cases.main(selection.native_args("run",site,payload,conf,args.out),
                        expected_cli_sha256=lock["files"]["bin/ec_file_cli"]["sha256"])
    need(digest(args.out/"plan.json")==header["ordered_plan"], "dispatched plan differs")
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    for action in ("plan","run"):
        p = subs.add_parser(action)
        for name in ("choice","kit","prepared","registration","out"):
            p.add_argument("--"+name,required=True,type=Path)
        if action=="plan":
            p.add_argument("--case",required=True)
            p.add_argument("--order",required=True)
        else:
            p.add_argument("--planned",type=Path,required=True)
    return execute(parser.parse_args())


if __name__=="__main__":
    try:
        sys.exit(main())
    except (KeyError,OSError,ValueError) as exc:
        sys.exit(str(exc))

"""Project registered repair paths onto a declared cluster without contacting a service."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import repair_paths
import source_matrix

need = source_matrix.require
R104_DRIVER = "4ab7c3ce3df5e3330f914e3a905bf76535ae7b1db74cb9e2d2e0189b0405c1c7"
R104_SELECTOR = "462edd269f916121af072384c97cab9887818a52f671d03c0a2d6018564a48d0"


def project(inv, cell, width):
    arm = repair_paths.describe(inv, cell["strategy"], cell["failed_shards"], width,
                                cell["source_order"], omit_survivor=cell.get("omit_survivor"))
    source_host = {e["slot"]: e["host"] for e in arm["initial_slots"]}
    selected = Counter(source_host[n] for n in cell["source_order"])
    copied = Counter(h for n, h in source_host.items() if n not in cell["failed_shards"])
    read_payload = {h: {"selected": selected[h]*width, "copy": copied[h]*width,
                        "total": (selected[h]+copied[h])*width} for h in sorted(set(source_host.values()))}
    return {"default_sources": arm["order_is_packaged_case_default"], "omit": cell.get("omit_survivor"),
            "sources": arm["source_order"], "payload": arm["totals"], "interhost_directions": arm["hosts"],
            "storage_read_payload": read_payload}


def compare(rows, host):
    default, = [key for key, row in rows.items() if row["default_sources"]]
    costs = {key: row["payload"]["all"]["cross_host_payload_bytes"] for key, row in rows.items()}
    low = min(costs.values())
    best = min((key for key in rows if costs[key] == low), key=lambda k: (k != default, k))
    result = {"default": default, "minimum_cross_host": best, "tied_for_minimum": list(sorted(k for k in costs if costs[k] == low)),
              "default_minus_minimum_bytes": costs[default]-low, "maximum_minus_minimum_bytes": max(costs.values())-low}
    if host:
        reads = {k:row["storage_read_payload"][host]["total"] for k,row in rows.items()}
        # Minimize the named host's source reads, then total cross-host payload. Preserve the baseline on ties.
        pick = min(rows, key=lambda k: (reads[k], costs[k], k != default, k))
        result["minimum_host_read"] = {"host":host, "case":pick, "saved_host_read_bytes":reads[default]-reads[pick],
                                       "change_in_cross_host_bytes":costs[pick]-costs[default]}
    return result


def analyze(prepared, registration, host=None):
    site = prepared/"site.json"
    intake = prepared/"intake.json"
    inv = repair_paths.inventory.load(site)
    topology = repair_paths.inventory.describe(inv)
    need(not host or host in {n["host"] for n in topology["nodes"] if n["slot"] < 12},
         "the requested read target must house a primary shard")
    raw = (registration/"registry.json").read_bytes()
    registry = json.loads(raw)
    pinned = registry["pinned"]
    need(registry["schema"] == "3fs-ec/source-choice/1" and registry["registered"] == 792
         and registry["dispatched"] == 0, "unsupported registration")
    need(pinned["site"] == source_matrix.digest(site) and pinned["intake"] == source_matrix.digest(intake)
         and json.loads(intake.read_bytes())["files"]["site.json"] == pinned["site"], "different declared site")
    need((pinned["driver"], pinned["registration_tool"], pinned["helpers"], pinned["runtime"], pinned["input"]) ==
         (R104_DRIVER, R104_SELECTOR, source_matrix.HELPERS, source_matrix.RUNTIME, source_matrix.INPUT),
         "different driver, selector, worker, runtime or fixture")
    configs = dict(source_matrix.configurations())
    need(set(registry["plans"]) == set(configs), "incomplete case coverage")
    plans, groups = {}, defaultdict(dict)
    for key, conf in configs.items():
        data = (registration/key/"plan.json").read_bytes()
        need(sha256(data).hexdigest() == registry["plans"][key], "plan digest differs: "+key)
        plan = json.loads(data)
        source_matrix.check_cell(plan, conf)
        need(plan["schema"] == 1 and plan["cluster_id"] == inv["cluster_id"] and plan["topology"] == topology
             and plan["input"]["bytes"] == 10*plan["shard_bytes"], "invalid topology or stripe: "+key)
        cell, = plan["cells"]
        row = project(inv, cell, plan["shard_bytes"])
        plans[key] = row
        if len(conf["lost"]) == 1:
            groups[(conf["lost"][0], conf["mode"])][key] = row
    comparisons = {f"lost-{n:02}-{mode}": compare(rows,host) for (n,mode),rows in groups.items()}
    return {"schema":"3fs-ec/registered-repair-paths/1", "scope":"one full stripe, clean logical payload before framing",
            "site_sha256":pinned["site"], "registry_sha256":sha256(raw).hexdigest(), "cluster":inv["cluster_id"],
            "dispatches":0, "measured_network_bytes":None, "measured_disk_bytes":None, "plans":plans,
            "single_loss_comparisons":comparisons}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("prepared", "registration", "out"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--read-host", help="also minimize modeled source-read bytes on this declared storage host")
    parser.add_argument("--focus", help="print one single-loss comparison, e.g. lost-00-helper-return")
    args = parser.parse_args()
    need(not args.out.exists(), "output already exists")
    result = analyze(args.prepared, args.registration, args.read_host)
    if args.focus:
        need(args.focus in result["single_loss_comparisons"], "unknown single-loss comparison")
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(result, stream, ensure_ascii=False, separators=(",", ":"))
        stream.write("\n")
    print(len(result["plans"]), "plans;", len(result["single_loss_comparisons"]), "single-loss comparisons;", args.out)
    if args.focus:
        comparison = result["single_loss_comparisons"][args.focus]
        print("policy\tregistered_case\tselected_cross_host_B\tcopy_cross_host_B\tall_cross_host_B\thost_source_read_B")
        policies = [("default",comparison["default"]), ("minimum-cross-host",comparison["minimum_cross_host"])]
        if args.read_host:
            policies.append(("minimum-host-read",comparison["minimum_host_read"]["case"]))
        for policy,key in policies:
            row = result["plans"][key]
            fields = [row["payload"][phase]["cross_host_payload_bytes"] for phase in ("selected_repair","healthy_copy","all")]
            read_bytes = row["storage_read_payload"][args.read_host]["total"] if args.read_host else "-"
            print(policy,key,*fields,read_bytes,sep="\t")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError) as exc:
        sys.exit(str(exc))

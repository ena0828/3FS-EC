#!/usr/bin/env python3
"""Attribute clean single-stripe repair payloads to declared endpoints, hosts and domains."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "multihost"))
import cases
import inventory

BLOCK = 65536
MAX_FRAGMENT = 16 * BLOCK


def endpoint(inv, slot):
    if slot is None:
        role = inventory.host(inv, inv["client"])
        return {"role": "client", "host": role["name"], "domain": role["domain"]}
    role = inventory.host_for_slot(inv, slot)
    return {"role": "storage", "slot": slot, "host": role["name"], "domain": role["domain"]}


def describe(inv, strategy, failed, shard_bytes, source_order=None, *, omit_survivor=None):
    cases.need(strategy in cases.MODES, "unknown repair strategy")
    cases.need(type(shard_bytes) is int and 1 <= shard_bytes <= MAX_FRAGMENT, "invalid full fragment size")
    cases.need(len(failed) in (1, 2), "a repair needs one or two failed logical shards")
    geometry = {"failures": len(failed), "failed_shards": failed}
    losses, mask, default_sources, new_layout = cases.repair_geometry(geometry)
    if omit_survivor is not None:
        geometry["omit_survivor"] = omit_survivor
    if source_order is not None:
        geometry["source_order"] = list(source_order)
    _, _, order, _ = cases.repair_geometry(geometry)
    fragments = (shard_bytes + BLOCK - 1) // BLOCK
    edges = []

    def add(phase, purpose, src, dst, payloads):
        origin, target = endpoint(inv, src), endpoint(inv, dst)
        edges.append({"phase": phase, "purpose": purpose, "from": origin, "to": target,
                      "cross_host": origin["host"] != target["host"], "cross_domain": origin["domain"] != target["domain"],
                      "exchanges": fragments, "payload_bytes": payloads * shard_bytes})

    erasures = len(losses)
    if strategy in ("central", "pipeline"):
        for slot in order:
            add("selected_repair", "source_read_response", slot, None, 1)
        writer = None
    else:
        add("selected_repair", "zero_accumulators_request", None, order[0], erasures)
        for src, dst in zip(order, order[1:]):
            add("selected_repair", "partial_accumulators_request", src, dst, erasures)
        # Results unwind over nine forwarding RPCs and the initial client RPC.
        returned = erasures if strategy == "helper-return" else 0
        kind = "completed_accumulators_response" if returned else "status_only_response"
        for downstream, upstream in zip(reversed(order), reversed(order[:-1])):
            add("selected_repair", kind, downstream, upstream, returned)
        add("selected_repair", kind, order[0], None, returned)
        writer = order[-1] if strategy == "helper-direct" else None
    for loss in losses:
        add("selected_repair", "replacement_append", writer, new_layout[loss], 1)
    for shard in range(12):
        if shard not in losses:
            add("healthy_copy", "healthy_read_response", shard, None, 1)
            add("healthy_copy", "healthy_new_allocation_append", None, new_layout[shard], 1)

    totals = {name: {"endpoint_payload_bytes": 0, "cross_host_payload_bytes": 0, "cross_domain_payload_bytes": 0}
              for name in ("selected_repair", "healthy_copy", "all")}
    loads = defaultdict(lambda: {"interhost_sent_bytes": 0, "interhost_received_bytes": 0})
    for e in edges:
        for group in (totals[e["phase"]], totals["all"]):
            group["endpoint_payload_bytes"] += e["payload_bytes"]
            if e["cross_host"]:
                group["cross_host_payload_bytes"] += e["payload_bytes"]
            if e["cross_domain"]:
                group["cross_domain_payload_bytes"] += e["payload_bytes"]
        if e["cross_host"]:
            loads[e["from"]["host"]]["interhost_sent_bytes"] += e["payload_bytes"]
            loads[e["to"]["host"]]["interhost_received_bytes"] += e["payload_bytes"]
    return {"schema": "3fs-ec-repair-paths/v1", "strategy": strategy, "losses": losses, "mask": mask,
            "source_order": order, "order_is_packaged_case_default": order == default_sources,
            "replacement_slots_by_logical_shard": new_layout, "shard_bytes": shard_bytes,
            "integrity_blocks_per_fragment": fragments, "integrity_block_bytes": BLOCK,
            "last_block_valid_bytes": shard_bytes - (fragments - 1) * BLOCK,
            "source_read_payload_bytes_at_storage": {"selected_sources": 10 * shard_bytes,
                                                    "healthy_copy_sources": (12 - erasures) * shard_bytes},
            "edges": edges, "totals": totals, "hosts": dict(sorted(loads.items())),
            "initial_slots": [endpoint(inv, i) for i in range(12)], "spares": [endpoint(inv, i) for i in (12, 13)],
            "scope": "fresh single-stripe allocations; one successful pass; payload fields before serialization; declared placement",
            "nic_bytes_measured": False, "physical_domains_verified": False, "disk_bytes_measured": False,
            "excluded": ["RPC/authentication framing", "control and metadata transactions", "drain and release",
                         "checks and stage queries", "retries and reconciliation", "foreground reads", "packet overhead"]}


def shard_ids(text):
    try:
        return [int(word) for word in text.split(",")]
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected comma-separated shard IDs") from error


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--inventory", required=True, type=Path)
    cli.add_argument("--strategy", choices=("all", *cases.MODES), default="all")
    cli.add_argument("--failed-shards", type=shard_ids, default=[0, 11], help="one or two sorted original logical IDs")
    cli.add_argument("--source-order", type=shard_ids, help="same ten source IDs in the order supplied to cases plan/run")
    cli.add_argument("--omit-survivor", type=int, choices=range(12),
                     help="healthy slot excluded only from single-loss reconstruction")
    cli.add_argument("--shard-bytes", type=int, default=131072, help="stored width of each fragment, in bytes")
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    raw = args.inventory.read_bytes()
    inv = inventory.load(args.inventory)
    cases.need(args.inventory.read_bytes() == raw, "inventory changed during validation")
    names = cases.MODES if args.strategy == "all" else (args.strategy,)
    result = {"schema": "3fs-ec-repair-path-study/v1", "cluster_id": inv["cluster_id"],
              "inventory_sha256": hashlib.sha256(raw).hexdigest(),
              "arms": {s: describe(inv, s, args.failed_shards, args.shard_bytes, args.source_order,
                                   omit_survivor=args.omit_survivor) for s in names}}
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(args.out)


if __name__ == "__main__":
    main()

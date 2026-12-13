"""Choose ten sources before preparing a native 3FS-EC helper-direct repair.

Prices are integer costs per payload byte between placement domains. Estimate a
fresh full-shard delivery. A resumed operation must keep its registered order.
"""
import argparse
from functools import cache
import json
from pathlib import Path


def _partition(sources, targets, client, prices):
    if (not isinstance(sources, dict) or not isinstance(targets, dict) or len(targets) not in (1, 2)
            or any(type(i) is not int for i in (*sources, *targets)) or sources.keys() & targets.keys()
            or (sources.keys() | targets.keys()) != set(range(12))):
        raise ValueError("expected one or two replacements and all other healthy shard positions")
    if (type(prices) is not list or not 1 <= len(prices) <= 15
            or any(type(row) is not list or len(row) != len(prices) for row in prices)
            or any(type(x) is not int or not 0 <= x < 1 << 64 for row in prices for x in row)):
        raise ValueError("expected a square nonnegative integer domain price matrix")
    if any(type(d) is not int or not 0 <= d < len(prices) for d in (client, *sources.values(), *targets.values())):
        raise ValueError("placement references an unknown domain")
    groups = {}
    for shard in sorted(sources):
        groups.setdefault(sources[shard], []).append(shard)
    return groups


def direct_order(sources, targets, client, prices):
    """Minimize (total price, largest sending stage, shard sequence), per shard byte."""
    groups = _partition(sources, targets, client, prices)
    domains = tuple(groups)
    count = tuple(len(groups[d]) for d in domains)
    omit = len(sources) - 10
    streams = len(targets)

    def steps(left, sender):
        # Within one domain sources are interchangeable for both costs. Use
        # the smallest remaining shard to break ties, including the omitted one.
        for i, domain in enumerate(domains):
            n = left[i]
            if n:
                shard = groups[domain][-n]
                rest = left[:i] + (n - 1,) + left[i + 1:]
                yield shard, rest, domain, streams * prices[sender][domain]

    @cache
    def optimum(left, sender):
        if sum(left) == omit:
            # The last helper sends one reconstructed stream to each target.
            tail = sum(prices[sender][d] for d in targets.values())
            return tail, tail
        best = None
        for _, rest, domain, price in steps(left, sender):
            total, peak = optimum(rest, domain)
            value = price + total, max(price, peak)
            if best is None or value < best:
                best = value
        return best

    try:
        # The first edge carries the actual all-zero accumulator from the client.
        total, peak = optimum(count, client)
        order = []
        remaining, sender, budget = count, client, total
        for _ in range(10):
            # A prior large edge can mask suffix peaks. Apply the *global*
            # bound when choosing the lexicographically first feasible suffix.
            for shard, rest, domain, price in sorted(steps(remaining, sender)):
                cost, maximum = optimum(rest, domain)
                if cost + price == budget and max(price, maximum) <= peak:
                    order.append(shard)
                    remaining, sender, budget = rest, domain, cost
                    break
            else:
                raise RuntimeError("failed to reconstruct the optimal helper order")
        return order, total, peak
    finally:
        optimum.cache_clear()


def _decimal(s):
    return (type(s) is str and 0 < len(s) <= 20 and s.isascii() and s.isdecimal()
            and str(int(s)) == s and int(s) < 1 << 64)


def plan_direct(snapshot, placement, stripe):
    """Return a proposal only. The queue and native journal still bind the actual repair."""
    if (type(snapshot) is not dict or type(placement) is not dict or not _decimal(stripe)
            or type(snapshot.get("schema")) is not int or snapshot["schema"] != 1
            or snapshot.get("kind") != "ec_tree_read_allocations" or snapshot.get("scope") != "captured_read_snapshot"
            or snapshot.get("network_io_performed") is not False
            or snapshot.get("metadata_observation_only") is not True or snapshot.get("gc_authorized") is not False
            or not isinstance(snapshot.get("journal"), dict) or snapshot["journal"].get("snapshot_state") != "active"
            or not isinstance(snapshot.get("cluster"), str) or not snapshot["cluster"]
            or snapshot["cluster"] != placement.get("cluster")
            or type(snapshot.get("shard_bytes")) is not int or not 1 <= snapshot["shard_bytes"] <= 1 << 20):
        raise ValueError("expected the matching active native read export")
    try:
        slots = [r for r in snapshot["slots"] if r["stripe_decimal"] == stripe]
        rows = [r for r in snapshot["revisions"] if r["stripe_decimal"] == stripe]
        if (len(slots) != 1 or slots[0]["kind"] != "data" or len(rows) != 1
                or not _decimal(rows[0]["revision_decimal"])
                or slots[0]["revision_decimal"] != rows[0]["revision_decimal"]):
            raise ValueError("expected a unique matching data revision")
        endpoints = rows[0]["endpoints"]
        if (len(endpoints) != 12 or any(type(e["shard"]) is not int or e["shard"] != i
                                        or not _decimal(e["node_decimal"]) or e["node_decimal"] == "0"
                                        for i, e in enumerate(endpoints))):
            raise ValueError("expected twelve ordered endpoint identities")
        nodes = placement["nodes"]
        replacements = placement["replacements"]
        if (not isinstance(nodes, dict) or not isinstance(replacements, dict)
                or any(not _decimal(i) or not _decimal(node) or node == "0"
                       for i, node in replacements.items())):
            raise ValueError("expected replacement shard and storage node decimal identifiers")
        targets = {int(i): nodes[node] for i, node in replacements.items()}
        sources = {e["shard"]: nodes[e["node_decimal"]] for e in endpoints if e["shard"] not in targets}
        order, total, peak = direct_order(sources, targets, placement["client"], placement["prices"])
    except (KeyError, TypeError) as err:
        raise ValueError("incomplete allocation export or placement") from err
    return dict(stripe_decimal=stripe, revision_decimal=rows[0]["revision_decimal"],
                replacement_mask_decimal=str(sum(1 << i for i in targets)), source_order=order,
                weighted_bytes=total * snapshot["shard_bytes"],
                peak_stage_weighted_bytes=peak * snapshot["shard_bytes"])


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--placement", type=Path, required=True,
                        help="JSON with cluster, nodes, replacements, client and prices")
    parser.add_argument("--stripe", required=True)
    args = parser.parse_args()
    try:
        proposal = plan_direct(json.loads(args.snapshot.read_bytes(), object_pairs_hook=_unique),
                               json.loads(args.placement.read_bytes(), object_pairs_hook=_unique), args.stripe)
    except (ValueError, OSError) as err:
        parser.error(str(err))
    print(json.dumps(proposal, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()

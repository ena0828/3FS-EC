"""Plan contiguous, one-stripe KV files before mode4-create; perform no I/O on 3FS."""
import argparse
import json
from pathlib import Path


_MIN_SLOT = 64 << 10        # chunk_engine/src/types/constants.rs
_MAX_SHARD = 16 * (64 << 10)  # fbs/storage/EcIntegrity.h
_DATA, _TOTAL = 10, 12


def _placement(size):
    shard = (size + _DATA - 1) // _DATA
    slot = max(_MIN_SLOT, 1 << (shard - 1).bit_length())
    return shard, slot


def plan_files(pages, max_pages):
    """Minimize (retained slot bytes, file count, retained fragment bytes).

    Each page is an immutable input descriptor. A common nonempty cohort is
    the caller's explicit permission to share owner, version, close and reclaim
    boundaries. Null means isolation. Each rewrite is an independent, in-place
    logical page update with a new 12-fragment stripe; no earlier allocation is
    credited as reclaimed. This models allocator leases, not filesystem blocks.
    """
    if not isinstance(pages, list) or not 1 <= len(pages) <= 4096:
        raise ValueError("expected an ordered batch of 1..4096 pages")
    if type(max_pages) is not int or not 1 <= max_pages <= 64:
        raise ValueError("max_pages must be an integer in 1..64")
    for page in pages:
        if not isinstance(page, dict) or set(page) != {"bytes", "rewrites", "cohort"}:
            raise ValueError("expected bytes, rewrites and cohort for every page")
        if type(page["bytes"]) is not int or not 1 <= page["bytes"] <= _DATA * _MAX_SHARD:
            raise ValueError("a page must fit one RS(10,2) stripe")
        if type(page["rewrites"]) is not int or not 0 <= page["rewrites"] < 1 << 63:
            raise ValueError("invalid number of independent page rewrites")
        cohort = page["cohort"]
        if cohort is not None and (type(cohort) is not str or not cohort.strip() or len(cohort) > 256):
            raise ValueError("expected a nonempty cohort ID or null")

    # Try every legal last file. Shorter last files break otherwise exact ties.
    best = [(0, 0, 0)]
    previous = [None]
    for stop, last in enumerate(pages, 1):
        optimum = None
        size = updates = 0
        for first in range(stop - 1, max(-1, stop - max_pages - 1), -1):
            page = pages[first]
            if first != stop - 1 and (last["cohort"] is None or page["cohort"] != last["cohort"]):
                break
            size += page["bytes"]
            if size > _DATA * _MAX_SHARD:
                break
            updates += page["rewrites"]
            shard, slot = _placement(size)
            slots, files, fragments = best[first]
            count = (updates + 1) * _TOTAL
            score = slots + count * slot, files + 1, fragments + count * shard
            if optimum is None or score < optimum:
                optimum = score
                selected = dict(first=first, stop=stop, logical_bytes=size, rewrites=updates,
                                shard_bytes=shard, slot_bytes=slot)
        best.append(optimum)
        previous.append(selected)
    groups = []
    end = len(pages)
    while end:
        group = previous[end]
        groups.append(group)
        end = group["first"]
    slots, files, fragments = best[-1]
    return dict(groups=groups[::-1], files=files, retained_slot_bytes=slots,
                retained_fragment_bytes=fragments, initial_slot_bytes=sum(g["slot_bytes"] * _TOTAL for g in groups))


def _object(items):
    mapping = dict(items)
    if len(mapping) != len(items):
        raise ValueError("duplicate layout field")
    return mapping


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pages", type=Path, help="JSON list of {bytes, rewrites, cohort}; null cohort isolates one page")
    parser.add_argument("--max-pages", type=int, required=True, help="maximum pages sharing a file, 1..64")
    args = parser.parse_args()
    batch = json.loads(args.pages.read_text(encoding="utf-8"), object_pairs_hook=_object)
    print(json.dumps(plan_files(batch, args.max_pages), sort_keys=True))

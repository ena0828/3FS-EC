"""Pack the two-sequence stories260K KV capture into context-identified 128-token pages."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack

SEQUENCES, TOKENS, PLANES = 2, 512, 10
PAGE_TOKENS, ROW_BYTES = 128, 32 * 4
PAGE_BYTES = PLANES * PAGE_TOKENS * ROW_BYTES


def layout(capture, token_ids, model, domain):
    """Read sequence / K then V layer / position / channel in little-endian binary32."""
    if len(capture) != SEQUENCES * TOKENS * PLANES * ROW_BYTES or len(token_ids) != SEQUENCES * TOKENS * 2:
        raise ValueError("expected the full stories260K two-sequence capture and uint16 token IDs")
    if len(model) != 32 or not domain:
        raise ValueError("model digest and a nonempty cache domain are required")
    if any(token >= 512 for token, in iter_unpack("<H", token_ids)):
        raise ValueError("token outside the stories260K vocabulary")
    contract = json.dumps(["stories260K-kv-page-v1", model.hex(), domain], ensure_ascii=False,
                          separators=(",", ":")).encode("utf8")
    root = sha256(contract).digest()
    keys, pages = [], {}
    for seq in range(SEQUENCES):
        sequence = []
        parent = root
        for start in range(0, TOKENS, PAGE_TOKENS):
            offset = 2 * (seq * TOKENS + start)
            parent = sha256(parent + token_ids[offset:offset + 2 * PAGE_TOKENS]).digest()
            key = parent.hex()
            chunks = []
            for plane in range(PLANES):
                offset = ((seq * PLANES + plane) * TOKENS + start) * ROW_BYTES
                chunks.append(capture[offset:offset + PAGE_TOKENS * ROW_BYTES])
            page = b"".join(chunks)
            if key in pages and pages[key] != page:
                raise ValueError("the same model, domain and token prefix produced unequal page bytes")
            pages[key] = page
            sequence.append(key)
        keys.append(sequence)
    return keys, pages


def unpack(keys, pages):
    result = bytearray()
    if len(keys) != SEQUENCES or any(len(seq) != TOKENS // PAGE_TOKENS for seq in keys):
        raise ValueError("unexpected sequence table")
    if any(len(pages[key]) != PAGE_BYTES for seq in keys for key in seq):
        raise ValueError("unexpected page size")
    plane_bytes = PAGE_TOKENS * ROW_BYTES
    for seq in keys:
        for plane in range(PLANES):
            start = plane * plane_bytes
            for key in seq:
                result.extend(pages[key][start:start + plane_bytes])
    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "tokens", "weights", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--domain", required=True)
    args = parser.parse_args()
    capture = args.capture.read_bytes()
    ids = args.tokens.read_bytes()
    model = sha256(args.weights.read_bytes()).digest()
    keys, pages = layout(capture, ids, model, args.domain)
    if unpack(keys, pages) != capture:
        raise ValueError("page round trip changed the capture")
    args.out.mkdir(mode=0o700)
    for key, data in pages.items():
        (args.out / (key + ".bin")).write_bytes(data)
    manifest = dict(format="stories260K-kv-page-v1", model_sha256=model.hex(), domain=args.domain,
                    capture_sha256=sha256(capture).hexdigest(), tokens_sha256=sha256(ids).hexdigest(),
                    sequence_pages=keys, page_bytes=PAGE_BYTES, content_sha256={
                        key: sha256(page).hexdigest() for key, page in pages.items()})
    with (args.out / "manifest.json").open("x", encoding="utf8", newline="\n") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()

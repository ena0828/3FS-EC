"""Materialize registered standalone pages and four-page bundles for native FILE trials."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kv_page_layout import layout, PAGE_BYTES, PAGE_TOKENS, unpack


def materialize(capture, tokens, weights, domain, out):
    model = sha256(weights).digest()
    sequences, pages = layout(capture, tokens, model, domain)
    order = list(dict.fromkeys(key for seq in sequences for key in seq))
    if unpack(sequences, pages) != capture:
        raise ValueError("cannot round-trip the original model capture")
    out.mkdir(mode=0o700)
    objects = []
    groups = [("separate", "p", [[k] for k in order]),
              ("groups_of_four", "g", [order[n:n + 4] for n in range(0, len(order), 4)])]
    for name, label, bundles in groups:
        for i, keys in enumerate(bundles):
            filename = f"{label}{i:02}.bin"
            data = b"".join(pages[key] for key in keys)
            (out / filename).write_bytes(data)
            objects.append(dict(layout=name, file=filename, keys=keys, logical_bytes=len(data),
                                sha256=sha256(data).hexdigest()))
    manifest = dict(schema="stories260K-file-objects/1", model_sha256=model.hex(), domain=domain,
                    capture_sha256=sha256(capture).hexdigest(), tokens_sha256=sha256(tokens).hexdigest(),
                    page_bytes=PAGE_BYTES, page_tokens=PAGE_TOKENS, sequence_pages=sequences,
                    content_sha256={k: sha256(pages[k]).hexdigest() for k in order}, objects=objects)
    with (out / "manifest.json").open("x", encoding="utf8", newline="\n") as stream:
        json.dump(manifest, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("capture", "tokens", "weights", "out"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--domain", required=True)
    args = parser.parse_args()
    materialize(args.capture.read_bytes(), args.tokens.read_bytes(), args.weights.read_bytes(), args.domain, args.out)

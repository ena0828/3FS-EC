"""Stage the R108.1 receipt correction for the frozen R105 single-host FILE runner."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import re
import runpy
import sys


CHOICE = "site/choice.py"
DISPATCH = "runtime/field_dispatch.py"
ORIGINAL = {
    CHOICE: "909303b712ed11bfa0fc58ca75cbdff67275d6fafc6732f893abd7c7ec145460",
    DISPATCH: "730742944801b54be4ce55d0698ee5422aa20216d9c748798d667e832cfe2b6e",
    "site/guest.py": "5a06eee3faa8166ebcf54876675576bb11473a111e9fae4c8f1373be855098d2",
    "site/domain.py": "6e43d8b4b8579b1ad022427214592255fbf5b25b11cf46484ab86f27beadf197",
    "site/audit_choice.py": "842f4c62ab18a763e76cc9043edeb4080d90362d8ed0088371c5f156fc5aa522",
}
FIXED_CHOICE = "4fa810da51960f418fc87c028065a1a895e42fc435dd77d5b5b21dd438fba321"


def replace_once(data, old, new):
    if data.count(old) != 1:
        raise ValueError("registered source expression missing or repeated")
    return data.replace(old, new)


def source_file(root, name):
    path = root / name
    if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_size > 128 * 1024:
        raise ValueError(f"expected a small regular file at {path}")
    return path.read_bytes()


def repair_choice(data):
    return replace_once(data, b"bytes=payload.stat().st_size()", b"bytes=payload.stat().st_size")


def corrected(source):
    source = source.resolve(strict=True)
    members = {}
    for name, digest in ORIGINAL.items():
        data = source_file(source, name)
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"wrong R105 input: {name}")
        members[name] = data
    choice = repair_choice(members[CHOICE])
    if sha256(choice).hexdigest() != FIXED_CHOICE:
        raise ValueError("corrected receipt differs from the verified field run")
    members[CHOICE] = choice
    dispatch = replace_once(members[DISPATCH], ORIGINAL[CHOICE].encode(), FIXED_CHOICE.encode())
    # The archived VM controller and session still belong to the original
    # runtime. Only the authorized runner scripts come from the staged copy.
    dispatch = replace_once(dispatch, b"import json\n", b"import json\nfrom pathlib import Path\n")
    members[DISPATCH] = replace_once(dispatch, b'src=ROOT.parent/"site"/name',
                                     b'src=Path(__file__).resolve().parents[1]/"site"/name')
    for name, data in members.items():
        compile(data, name, "exec")
    members["SHA256SUMS"] = "".join(f"{sha256(b).hexdigest()}  {n}\n" for n, b in sorted(members.items())).encode()
    return members


def stage(members, out):
    # Reserve an empty directory before writing. Register only files created
    # by this invocation; a failed original check never reaches this step.
    with ExitStack() as rollback:
        out.mkdir()
        rollback.callback(out.rmdir)
        for subdir in ("site", "runtime"):
            folder = out / subdir
            folder.mkdir()
            rollback.callback(folder.rmdir)
        for name, data in members.items():
            path = out / name
            with path.open("xb") as writer:
                rollback.callback(path.unlink)
                writer.write(data)
        rollback.pop_all()


def verify(members, out):
    out = out.resolve(strict=True)
    expected_paths = set(members) | {"site", "runtime"}
    if {p.relative_to(out).as_posix() for p in out.rglob("*")} != expected_paths:
        raise ValueError("staged tree contains missing or extra members")
    for name, expected in members.items():
        if source_file(out, name) != expected:
            raise ValueError(f"wrong R108.1 member: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ("stage", "verify", "dispatch"):
        sub = commands.add_parser(action)
        sub.add_argument("--source", type=Path, required=True, help="R105 tree containing site and runtime")
        sub.add_argument("--out", type=Path, required=True, help="separate R108.1 working copy")
        if action == "dispatch":
            sub.add_argument("--runtime", type=Path, required=True, help="complete original R105 VM controller")
            sub.add_argument("action", choices=("prepare", "execute", "collect"))
            sub.add_argument("collection", nargs="?")
    args = parser.parse_args()
    members = corrected(args.source)
    if args.command == "stage":
        stage(members, args.out)
    verify(members, args.out)
    if args.command == "dispatch":
        if (args.action == "collect") != bool(args.collection):
            parser.error("collect requires a collection name; other actions do not accept one")
        if args.collection and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", args.collection):
            parser.error("use a simple collection name")
        runtime = args.runtime.resolve(strict=True)
        if sha256(source_file(runtime, "field_dispatch.py")).hexdigest() != ORIGINAL[DISPATCH]:
            raise ValueError("unrecognized legacy VM dispatcher")
        source = (args.out / DISPATCH).resolve(strict=True)
        sys.path.insert(0, str(runtime))
        sys.argv = [str(source), args.action] + ([args.collection] if args.collection else [])
        runpy.run_path(str(source), run_name="__main__")
    else:
        print(f"{args.command}: {len(ORIGINAL)} Python files, choice SHA-256 {FIXED_CHOICE}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(str(error))

"""Verify and unpack a field release without starting services or contacting a site."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
from zipfile import BadZipFile, ZipFile


LOCK = "SHA256SUMS"
RESERVED = re.compile(r"^(?:AUX|CON|PRN|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])(?:\.|$)", re.I)
BASELINES = {
    "3fs-ec-field-r100.zip": "1327a4b550e1726bab679cdc11165581c98ea69e2cf6e3c6c754a17edb4b5934",
    "集群测试全套-R1.3-KV3.1.zip": "9c7101cdd6cff588be29ba18fa87405f4ccd171873967606e3b90a233745e5d3",
}


def manifest(archive):
    names = archive.namelist()
    folded = {name.casefold() for name in names}
    if len(names) != len(folded) or LOCK not in names:
        raise ValueError("清单缺失或存在重名文件")
    hashes = {}
    for line in archive.read(LOCK).decode("utf-8").splitlines():
        digest, name = line.split("  ", 1)
        parts = name.split("/")
        if (not re.fullmatch("[a-f0-9]{64}", digest) or name in hashes or
                any(not part or part in (".", "..") or part.endswith((" ", ".")) or
                    RESERVED.match(part) for part in parts) or
                any(char in name for char in '\\:<>"|?*') or any(ord(c) < 32 for c in name)):
            raise ValueError("清单路径或摘要无效")
        hashes[name] = digest
    if set(names) != set(hashes) | {LOCK} or LOCK in hashes:
        raise ValueError("压缩包与清单成员不同")
    if any(hashes.get(name) != digest for name, digest in BASELINES.items()):
        raise ValueError("冻结基座摘要不匹配")
    if any(str(parent).casefold() in folded
           for name in names for parent in PurePosixPath(name).parents):
        raise ValueError("同一路径既是文件又是父目录")
    return hashes


def verify(archive):
    hashes = manifest(archive)
    total = 0
    for name, expected in hashes.items():
        with archive.open(name) as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != expected:
                raise ValueError(f"文件内容与清单不符 {name}")
        total += archive.getinfo(name).file_size
    return {"verified_members": len(hashes), "verified_bytes": total, "service_starts": 0}


def unpack(archive, destination):
    if os.path.lexists(destination):
        raise FileExistsError(f"目标已存在，请指定新目录 {destination}")
    destination.mkdir(mode=0o700)
    for name in archive.namelist():
        target = destination / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with archive.open(name) as source, target.open("xb") as output:
            shutil.copyfileobj(source, output, length=1024 * 1024)


def main():
    cli = argparse.ArgumentParser(description="校验或展开离线集群测试发行包。")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="逐件校验，不解包")
    commands.add_parser("open", help="校验后解包到新目录").add_argument("directory", type=Path)
    args = cli.parse_args()
    try:
        with ZipFile(Path(sys.argv[0]).resolve()) as archive:
            receipt = verify(archive)
            if args.command == "open":
                unpack(archive, args.directory)
                receipt["manual"] = str((args.directory / "开始集群实验.md").resolve())
        print(json.dumps(receipt, ensure_ascii=False))
    except (BadZipFile, KeyError, OSError, ValueError) as exc:
        print(f"领取未完成。{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

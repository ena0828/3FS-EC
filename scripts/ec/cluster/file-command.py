#!/usr/bin/env python3
"""易读的 EC 文件命令入口；打印等价命令后以 exec 交给原生客户端。"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shlex
import sys


RIGHTS = {"read": 1, "write": 2, "read-write": 3}
NAMESPACE_COMMANDS = {"unlink", "resume-unlink", "inspect-unlink"}
LOCAL_EXPORT_COMMANDS = {"export-read-allocations", "export-output-identities"}
MISSING_REPAIR_COMMANDS = {"repair-missing": "repair", "prepare-repair-missing": "prepare-repair"}


def transport_module():
    spec = importlib.util.spec_from_file_location("file_experiment_transport", Path(__file__).with_name("experiment-runner.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def decimal(value):
    if not value.isascii() or not value.isdecimal() or (len(value) > 1 and value.startswith("0")):
        raise argparse.ArgumentTypeError("使用无前导零的非负十进制整数")
    if len(value) > 20 or int(value) > 2**64 - 1:
        raise argparse.ArgumentTypeError("数值超过 uint64 范围")
    return value


def shards(value, sizes):
    items = tuple(int(decimal(part)) for part in value.split(","))
    if len(items) not in sizes or len(set(items)) != len(items) or any(item > 11 for item in items):
        raise argparse.ArgumentTypeError("分片索引须为0至11、互不重复，目标1或2片，源恰好10片")
    return items


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, required=True, help="已配置 --file-api 的实验目录")
    p.add_argument("--show-command", action="store_true", help="仅显示命令，不运行实验")
    sub = p.add_subparsers(dest="action", required=True)
    for name in ("create", "open", "resume-open", "pwrite", "resume", "query", "seal", "close",
                 "read", "resume-read", "release-read", "export-read-allocations", "truncate", "resume-truncate", "query-truncate",
                 "close-truncate-debt", "append", "resume-append", "query-append", "seal-append",
                 "fsync", "resume-fsync", "repair", "prepare-repair", "resume-repair", "query-repair", "close-repair-debt",
                 *MISSING_REPAIR_COMMANDS,
                 "unlink", "resume-unlink", "inspect-unlink", "export-output-identities"):
        item = sub.add_parser(name)
        action = MISSING_REPAIR_COMMANDS.get(name, name)
        item.add_argument("--run-dir", type=Path, required=True, help="该操作的固定日志目录；新操作必须使用新目录")
        if action in ("repair", "resume-repair", "query-repair", "close-repair-debt"):
            item.add_argument("--metrics", action=argparse.BooleanOptionalAction, default=None,
                              help="显式开启/关闭本次原生修复计量；默认沿用配置（默认关闭），开启有计量开销")
        if action in ("repair", "resume-repair"):
            item.add_argument("--client-read-order", choices=("plan", "staggered", "block-first"),
                              help="仅用于客户端流水线。按计划读、错开起始源或优先并行读取同一块的源分片")
            item.add_argument("--client-append-policy", choices=("sequential", "write-first"),
                              help="仅用于客户端流水线。write-first 优先写入已完成的块，须同时指定 block-first")
        if action in ("pwrite", "read", "truncate", "append", "fsync", "repair", "prepare-repair", "unlink"):
            item.add_argument("--session", type=Path, required=True, help="已接受会话的原日志目录")
        if name in ("pwrite", "read"):
            item.add_argument("--offset", type=decimal, required=True, help="字节偏移")
        if name in ("pwrite", "append"):
            item.add_argument("--input", type=Path, required=True)
        if name in ("read", "resume-read", *LOCAL_EXPORT_COMMANDS):
            item.add_argument("--output", type=Path, required=True, help="新的独占输出文件")
        if name == "export-output-identities":
            item.add_argument("--kind", choices=("pwrite", "repair", "truncate"), required=True,
                              help="原日志类型；仅导出固定候选身份，不查询Meta或认定输出已物化")
        if name == "read":
            item.add_argument("--length", type=decimal, required=True, help="最大读取字节数，实际受 EOF 限制")
        if action in ("repair", "prepare-repair"):
            item.add_argument("--stripe", type=decimal, required=True, help="文件中的条带索引")
            item.add_argument("--targets", type=lambda value: shards(value, (1, 2)), required=True,
                              help="待重建的1或2个分片索引，以英文逗号分隔，例如0,11")
            item.add_argument("--sources", type=lambda value: value if value == "auto" else shards(value, (10,)),
                              default="auto", help="指定10个源分片及顺序。helper 可省略或填 auto，由客户端选序")
            item.add_argument("--strategy", choices=("central", "pipeline", "helper"), required=True)
            missing = name in MISSING_REPAIR_COMMANDS
            item.add_argument("--layout", choices=("shared",) if missing else ("full", "shared"),
                              default="shared" if missing else None,
                              help="仅补缺固定使用 shared；恢复时使用原 run-dir 和 resume-repair" if missing else
                                   "full 为全部分片分配新位置，shared 仅替换缺失分片；默认 full")
            item.add_argument("--delivery", choices=("return", "direct"), default=None,
                              help="仅 helper 策略：return 回传客户端写入（默认）；direct 末站直写目标")
            item.add_argument("--window", choices=("1", "2", "3", "4"), default="2")
        if name == "truncate":
            item.add_argument("--length", type=decimal, required=True, help="新文件长度，单位为字节")
        if name in ("create", "open"):
            item.add_argument("--rights", choices=RIGHTS, default="read-write")
        if name == "create":
            item.add_argument("--path", required=True, help="3FS 中的绝对文件路径")
            item.add_argument("--shard-bytes", type=decimal, default="1048576")
            item.add_argument("--permission", type=decimal, default="384", help="权限的十进制值，384 对应 0600")
        if name == "unlink":
            item.add_argument("--path", required=True, help="待删除的单个3FS绝对路径；以原会话对象身份约束，禁止递归")
        if name == "open":
            item.add_argument("--inode", type=decimal, required=True)
            item.add_argument("--incarnation", required=True)
            item.add_argument("--birth", required=True)
    return p


def absolute(path):
    if not path.is_absolute() or path != path.resolve():
        raise ValueError(f"要求无符号链接的绝对路径：{path}")
    return str(path)


def command(args):
    action = MISSING_REPAIR_COMMANDS.get(args.action, args.action)
    root = Path(absolute(args.root))
    manifest = json.loads((root / "cluster.json").read_text(encoding="utf-8"))
    if manifest.get("file_api") is not True or manifest.get("root") != str(root):
        raise ValueError("此目录未明确配置文件 API；请使用新目录 prepare --profile gc --file-api")
    # Keep the historical TCP command-only wrapper usable before packaging.
    # An explicit RDMA profile must already have coherent prepared configs.
    from native_v2_config import transport_settings
    transport = transport_settings(manifest)
    if transport is not None:
        transport_module().prepared_transport(root, root / "client/file-client.toml", file_api=True,
                                               require_initialized=False)
    options = {"run_dir": absolute(args.run_dir)}
    mapping = {"session": "session_run_dir", "offset": "offset_decimal", "input": "input_file",
               "output": "output_file", "length": "length_decimal", "path": "file_path",
               "shard_bytes": "shard_bytes", "permission": "permission", "inode": "inode_decimal",
               "incarnation": "incarnation", "birth": "birth", "kind": "output_kind"}
    for source, target in mapping.items():
        if hasattr(args, source):
            value = getattr(args, source)
            options[target] = absolute(value) if isinstance(value, Path) else value
    if action in ("repair", "prepare-repair"):
        missing = args.action in MISSING_REPAIR_COMMANDS
        if missing and args.layout not in (None, "shared"):
            raise ValueError("仅补缺入口要求 shared 布局；全条带换址请使用 repair/prepare-repair --layout full")
        layout = "shared" if missing else args.layout
        if args.delivery is not None and args.strategy != "helper":
            raise ValueError("--delivery 只适用于 helper 修复策略")
        if args.sources == "auto":
            if args.strategy != "helper":
                raise ValueError("central 和 pipeline 必须用 --sources 指定10个源分片")
            order = "auto"
        else:
            if set(args.targets) & set(args.sources):
                raise ValueError("固定源集合不得包含待重建片")
            order = ",".join(map(str, args.sources))
        options.update(repair_stripe_decimal=args.stripe,
                       repair_mask_decimal=str(sum(1 << item for item in args.targets)),
                       repair_source_order=order, repair_mode=args.strategy, repair_window_decimal=args.window)
        if args.delivery is not None:
            options["repair_delivery"] = args.delivery
        if layout is not None:
            options["repair_layout"] = layout
    read_order = getattr(args, "client_read_order", None)
    append_policy = getattr(args, "client_append_policy", None)
    if read_order is not None or append_policy is not None:
        # On resume only the native journal knows the immutable strategy.
        if action != "resume-repair" and (action != "repair" or args.strategy != "pipeline"):
            raise ValueError("客户端读写调度只适用于 pipeline 修复或续传")
        if append_policy == "write-first" and read_order != "block-first":
            raise ValueError("write-first 须同时指定 --client-read-order block-first")
        if read_order is not None:
            options["repair_client_read_order"] = read_order
        if append_policy is not None:
            options["repair_client_append_policy"] = append_policy
    if hasattr(args, "rights"):
        options["session_rights"] = RIGHTS[args.rights]
    if getattr(args, "metrics", None) is not None:
        options["repair_metrics"] = "true" if args.metrics else "false"
    if transport is not None:
        options["storage_transport"] = "rdma"
    if args.action in ("create", "unlink") and not args.path.startswith("/"):
        raise ValueError("--path 必须为 3FS 绝对路径")
    return [str(root / "bin/ec_file_cli"), f"--cfg={root / 'client/file-client.toml'}",
            *[f"--config.{key}={value}" for key, value in options.items()], "mode4-" + action]


def main():
    args = parser().parse_args()
    argv = command(args)
    environment = os.environ.copy()
    environment.pop("LD_PRELOAD", None)
    environment["LD_LIBRARY_PATH"] = str(args.root / "lib")
    print("等价命令：", flush=True)
    print("env -u LD_PRELOAD " + shlex.quote("LD_LIBRARY_PATH=" + environment["LD_LIBRARY_PATH"]) +
          " " + shlex.join(argv), flush=True)
    if args.show_command:
        return 0
    if sys.platform != "linux":
        raise ValueError("实际运行须在 Linux/WSL 中进行")
    if args.action not in LOCAL_EXPORT_COMMANDS and args.action not in NAMESPACE_COMMANDS:
        module = transport_module()
        binding = module.prepared_transport(args.root, args.root / "client/file-client.toml", file_api=True)
        module.bind_transport_run(args.root, args.run_dir, binding, [argv[0]])
    # No timer, sampling thread, retry or identity generation survives exec.
    # The native journal owns operation and recovery semantics.
    os.execve(argv[0], argv, environment)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print(f"未启动原生操作：{error}", file=sys.stderr)
        sys.exit(2)

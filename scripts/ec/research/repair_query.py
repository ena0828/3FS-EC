"""Collect a single same-intent mode4-query-repair observation on the original FILE client."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import time
from uuid import UUID


WORKER = "0df1f7e6d538db4e35e80e9fa443ec0834cd16c29f581d99e2a84669b31affa6"
ELF = "c9d2cbb250014a5b6e88c71115dbc95d7d90085aa0753749b1dc86129147ef9e"
UUIDS = ("client_namespace", "incarnation", "session", "operation", "child", "plan", "source_pin", "captured_root")
NUMBERS = ("inode_decimal", "captured_sequence_decimal", "captured_epoch_decimal", "stripe_decimal", "replacement_mask_decimal")
KEYS = ("cluster", *UUIDS, *NUMBERS, "strategy", "delivery", "window", "source_order")


def require(test, reason):
    if not test:
        raise ValueError(reason)


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "duplicate JSON key: " + k)
        result[k] = v
    return result


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def put(path, value):
    with path.open("x", encoding="utf8") as out:
        json.dump(value, out, ensure_ascii=False, indent=2, allow_nan=False)
        out.write("\n")


def native_log(path):
    records = [json.loads(s, object_pairs_hook=unique) for s in path.read_bytes().splitlines() if s.lstrip().startswith(b"{")]
    require(len(records) == 1, f"expected one native JSON record: {path.name}")
    return records[0]


def identity(r):
    out = {k:r[k] for k in KEYS}
    for k in UUIDS:
        require(isinstance(r[k], str) and str(UUID(r[k])) == r[k] and UUID(r[k]).int, "missing or noncanonical " + k)
    for k in NUMBERS:
        require(isinstance(r[k], str) and re.fullmatch(r"0|[1-9][0-9]*", r[k]), "invalid " + k)
    require(isinstance(r["source_order"], list) and len(r["source_order"]) == 10 and
            all(type(v) is int and 0 <= v < 12 for v in r["source_order"])
            and len(set(r["source_order"])) == 10, "source order")
    require(type(r["window"]) is int and r["window"] > 0 and int(r["inode_decimal"]) > 0 and
            (r["strategy"],r["delivery"]) in {("central","return"),("pipeline","return"),("helper","return"),("helper","direct")},
            "invalid original geometry")
    return out


def receipt_command(child, label):
    cmds = [c for c in child["commands"] if c["label"] == label]
    require(len(cmds) == 1, "missing or repeated original record: " + label)
    return cmds[0]


def original(root_file, case_file):
    root, child = read(root_file), read(case_file)
    case = PurePosixPath(child["case_remote"])
    run = PurePosixPath(root["case_directory"])
    require(case.is_absolute() and run == case.parent and run.name == root["run"] and
            re.fullmatch(r"ec76-[0-9a-f]{32}", run.name) and re.fullmatch(r"case-[0-9]{4,}", case.name), "case path or run mismatch")
    home = run.parent.parent
    require(run.parent.name == "cases" and re.fullmatch(r"/data/ec-labs/[A-Za-z][A-Za-z0-9_-]{0,47}",str(home)), "invalid deployment root")
    worker, elf, cfg = run/"case_client.py", home/"bin/ec_file_cli", home/"client/file-client.toml"
    hashes = root["client_file_sha256"]
    require(hashes[str(worker)] == WORKER and hashes[str(elf)] == ELF and re.fullmatch("[0-9a-f]{64}",hashes[str(cfg)]), "unlocked worker/ELF or missing config")
    c = receipt_command(child,"repair")
    argv = c["argv"]
    record, = c["business"]
    intent = identity(record)
    require(c["action"]=="repair" and argv[0]==str(elf) and argv[-1]=="mode4-repair"
            and argv.count("--cfg="+str(cfg))==1 and [v for v in argv if v.startswith("--config.run_dir=")]==["--config.run_dir="+str(case/"repair")]
            and record["command"]=="mode4-repair" and record["schema"]==1 and str(home.name)==intent["cluster"], "first command/path/cluster mismatch")
    require(re.fullmatch("[0-9a-f]{64}", c["record_data_sha256"]) and type(c["exit_code"]) is int, "missing original journal fingerprint/exit")
    require(c["stdout_path"]==str(case/"repair.log") and c["stderr_path"]==str(case/"repair.stderr"), "wrong original stream path")
    require(all(re.fullmatch("[0-9a-f]{64}", c[k]) for k in ("stdout_sha256", "stderr_sha256")), "missing first stream digest")
    return root, child, case, home, c, intent


def streams(c, raw_dir):
    for k in ("stdout","stderr"):
        path=raw_dir/PurePosixPath(c[k+"_path"]).name
        require(sha(path)==c[k+"_sha256"], "stream digest mismatch: "+str(path))
    item=native_log(raw_dir/PurePosixPath(c["stdout_path"]).name)
    require(json.dumps([item],sort_keys=True)==json.dumps(c["business"],sort_keys=True),"raw JSON differs from worker record")
    return item


def classify(r, code, intent):
    require(r["command"]=="mode4-query-repair" and r["schema"]==1 and identity(r)==intent, "query identity or command mismatch")
    if code!=0 or r["failure"] is not None or r["revalidated"] is not True:
        return "unknown"
    state=r["state"]
    require(state in ("Missing","Planned","Published","Aborted") and r["observed"] is (state!="Missing")
            and r["published"] is (state=="Published"), "contradictory query response")
    if state=="Published":
        require(r["output_drained"] is True, "published without drained output")
    return state


def evidence(args, out):
    root,child,case,home,c,intent=original(args.root_result,args.case_result)
    raw_dir=args.raw if args.action=="audit" else Path(case)
    streams(c,raw_dir)
    original_hashes=dict(root_result=sha(args.root_result),case_result=sha(args.case_result),
                         stdout=c["stdout_sha256"],stderr=c["stderr_sha256"],record_data=c["record_data_sha256"])
    put(out/"first.json",dict(sha256=original_hashes,identity=intent,case_remote=str(case),exit_code=c["exit_code"],
            native_state=c["business"][0].get("state"),failure=c["business"][0].get("failure"),
            case_state=child["state"],run_state=root["state"],client_boot=child.get("client_boot")))
    if args.action=="audit":
        q=receipt_command(child,"query-repair")
        require(q["action"]=="query-repair" and q["argv"]==[str(home/"bin/ec_file_cli"),"--cfg="+str(home/"client/file-client.toml"),
                "--config.run_dir="+str(case/"repair"),"mode4-query-repair"] and q["stdout_path"]==str(case/"query-repair.log")
                and q["stderr_path"]==str(case/"query-repair.stderr") and q["record_data_sha256"]==c["record_data_sha256"],
                "archived query path or journal differs")
        reply=streams(q,raw_dir)
        state=classify(reply,q["exit_code"],intent)
        put(out/"result.json",dict(scope="archived_native_query",original_exit=c["exit_code"],query_exit=q["exit_code"],
            identity=identity(reply),observation=state,output_drained=reply["output_drained"],source_released=reply["source_released"],
            all_cleanup_complete=reply["all_cleanup_complete"],query_stdout_sha256=q["stdout_sha256"],query_stderr_sha256=q["stderr_sha256"],
            original_journal_receipt_sha256=c["record_data_sha256"],query_journal_receipt_sha256=q["record_data_sha256"],
            archived_journal_bytes_rehashed=False,dispatched=0))
        return 0 if state!="unknown" else 1
    require(sys.platform=="linux" and os.geteuid()!=0,"use the original ordinary Linux client account")
    require(out.parent==Path(case) and out.name.startswith("query-evidence-"),"output must be a new query-evidence-* below this original case")
    paths=[Path(home/"bin/ec_file_cli"),Path(home/"client/file-client.toml"),Path(case.parent/"case_client.py"),Path(case/"repair/record.data")]
    for p in paths:
        require(p.is_file() and p.resolve(strict=True)==p, "required path missing or redirected: "+str(p))
    for p in paths[:3]:
        require(sha(p)==root["client_file_sha256"][str(p)],"live runtime/config differs: "+str(p))
    journal=paths[-1]
    before=sha(journal)
    require(before==c["record_data_sha256"],"live immutable journal differs from first repair")
    item=dict(label="query-only",action="query-repair",options={"run_dir":str(case/"repair")})
    argv=[sys.executable,"-IB",str(paths[2]),str(home),str(out)]
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    put(out/"launch.json",dict(argv=argv,lanes=[[item]],before_sha256=before,
        before_state_files=sum(1 for _ in journal.parent.glob("state-*.data")),boot=boot))
    started=time.monotonic_ns()
    with (out/"worker.stdout").open("xb") as stdout,(out/"worker.stderr").open("xb") as stderr:
        rc=subprocess.run(argv,input=json.dumps([[item]]).encode(),stdout=stdout,stderr=stderr).returncode
    after=sha(journal)
    end=time.monotonic_ns()
    put(out/"worker-exit.json",dict(exit=rc,elapsed_ns=end-started,after_sha256=after,
                                   after_state_files=sum(1 for _ in journal.parent.glob("state-*.data"))))
    require(rc==0 and before==after,"incomplete query or live journal body changed")
    doc=read(out/"worker.stdout")
    q,=doc["commands"]
    require(doc["boot"]==boot and q["action"]=="query-repair" and q["label"]=="query-only" and
            q["stdout_path"]==str(out/"query-only.log") and q["stderr_path"]==str(out/"query-only.stderr")
            and q["record_data_sha256"]==before and q["argv"]==[str(paths[0]),"--cfg="+str(paths[1]),
                    "--config.run_dir="+str(journal.parent),"mode4-query-repair"],"unexpected native query receipt")
    reply=streams(q,out)
    state=classify(reply,q["exit_code"],intent)
    require(sha(args.root_result)==original_hashes["root_result"] and sha(args.case_result)==original_hashes["case_result"],
            "original case receipts changed")
    streams(c,raw_dir)
    put(out/"result.json",dict(scope="live_single_query",identity_before=intent,identity_after=identity(reply),
        original_exit=c["exit_code"],query_exit=q["exit_code"],observation=state,record_data_before=before,
        record_data_after=after,stdout_sha256=q["stdout_sha256"],stderr_sha256=q["stderr_sha256"],failure=reply["failure"],
        output_drained=reply["output_drained"],source_released=reply["source_released"],all_cleanup_complete=reply["all_cleanup_complete"]))
    return 0 if state!="unknown" else 1


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    for name in ("audit","query"):
        cmd=sub.add_parser(name)
        for arg in ("root-result","case-result","out"):
            cmd.add_argument("--"+arg,type=Path,required=True)
        if name=="audit":
            cmd.add_argument("--raw",type=Path,required=True)
    args=p.parse_args()
    os.umask(0o077)
    try:
        out=args.out.absolute()
        require(out.parent.resolve(strict=True)==out.parent, "output parent is redirected")
        if args.action=="query":
            _,_,case,_,_,_=original(args.root_result,args.case_result)
            require(sys.platform=="linux" and os.geteuid()!=0 and out.parent==Path(case) and out.name.startswith("query-evidence-"),
                    "use a new query-evidence-* directory on the original Linux client")
        out.mkdir(mode=0o700)
    except (OSError,KeyError,ValueError,TypeError,IndexError) as e:
        p.exit(2,str(e)+"\n")
    try:
        return evidence(args,out)
    except (OSError,KeyError,ValueError,TypeError,IndexError) as e:
        put(out/"incomplete.json",dict(observation="unknown",reason=str(e)))
        p.exit(2,str(e)+"\n")


if __name__=="__main__":
    sys.exit(main())

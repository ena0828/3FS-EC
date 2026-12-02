"""SSH transport for a declared lab host; host authentication uses OpenSSH."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path


class Remote:
    def __init__(self, host):
        self.host = host
        self.prefix = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                       "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=20",
                       "-o", "ServerAliveCountMax=3", host["ssh"]]

    def command(self, argv):
        if isinstance(argv, (str, bytes)) or not argv:
            raise ValueError("remote command must be a nonempty argument sequence")
        return self.prefix + [shlex.join([str(x) for x in argv])]

    def run(self, argv, *, input_bytes=None, timeout=120, check=True):
        result = subprocess.run(self.command(argv), input=input_bytes, capture_output=True,
                                timeout=timeout)
        if check and result.returncode:
            raise RuntimeError(f"{self.host['name']}: {argv[0]} exited {result.returncode}; "
                               + result.stderr.decode(errors="replace")[-1500:])
        return result

    def put(self, local_path, remote_path):
        script = """import os,sys,tempfile,shutil
from pathlib import Path
path=Path(sys.argv[1])
fd,tmp=tempfile.mkstemp(dir=path.parent)
try:
    with os.fdopen(fd,'wb') as dest:
        shutil.copyfileobj(sys.stdin.buffer,dest,1<<20)
        dest.flush()
        os.fsync(dest.fileno())
    os.replace(tmp,path)
finally:
    if os.path.exists(tmp): os.unlink(tmp)
"""
        with Path(local_path).open("rb") as src:
            result = subprocess.run(self.command(["python3", "-c", script, remote_path]),
                                    stdin=src, capture_output=True, timeout=1800)
        if result.returncode:
            raise RuntimeError(f"{self.host['name']}: upload failed: {result.stderr.decode(errors='replace')[-800:]}")

    def get(self, remote_path, local_path):
        path = Path(local_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as dest:
                result = subprocess.run(self.command(["cat", "--", remote_path]), stdout=dest,
                                        stderr=subprocess.PIPE, timeout=1800)
            if result.returncode:
                raise RuntimeError(f"{self.host['name']}: download failed: {result.stderr.decode(errors='replace')[-800:]}")
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

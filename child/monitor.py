"""Isolated Linux x64 experiment. A single subreaper per scoped npm invocation."""
import ctypes
import fcntl
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys

def check(value):
    if not value:
        raise RuntimeError("unverified dependency group")

def private(st):
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077

def supervise():
    fd = int(sys.argv[1])
    ticket = sys.argv[2]
    command = sys.argv[3:]
    check(3 <= fd <= 255 and command[:2] == ["npm","install"] and "--ignore-scripts" in command)
    check(sys.platform=="linux" and os.uname().machine=="x86_64")
    base=Path(os.environ["HOME"])
    check(base.parent.name=="lab-homes" and base.resolve()==base and base.name.startswith("trial-"))
    root=base/"extensions"
    cwd=Path.cwd()
    check(cwd.parent.parent==root and cwd.parent.name.startswith(".disabled-stage-"))
    check(cwd.name.startswith(".prepared-") and root.resolve()==root)
    held=os.fstat(fd)
    check(private(held) and os.path.samestat(held,root.lstat()))
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    check(signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL)
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(36,1,0,0,0)!=0:
        raise OSError(ctypes.get_errno(),"subreaper unavailable")
    enabled=ctypes.c_int()
    check(libc.prctl(37,ctypes.byref(enabled),0,0,0)==0 and enabled.value==1)
    records=os.open(base/"records",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    check(private(os.fstat(records)))
    name=".dependency-running"
    data=json.dumps({"root":[held.st_dev,held.st_ino],"stage":cwd.parent.name,
                     "supervisor":os.getpid(),"ticket":ticket,"version":2},sort_keys=True).encode()
    receipt=os.open(name,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600,dir_fd=records)
    check(os.write(receipt,data)==len(data))
    os.fsync(receipt)
    os.fsync(records)
    # This trusted process owns the descriptor. The wrapper and npm do not need it.
    child=subprocess.Popen(command,close_fds=True)
    code=child.wait()
    success=code==0
    while True:
        try:
            _,status=os.waitpid(-1,0)
        except ChildProcessError:
            break
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status)!=0:
            success=False
    # No finalization in a finally block. Interrupted observations remain unresolved.
    check(os.path.samestat(held,root.lstat()))
    check(os.path.samestat(os.fstat(records),(base/"records").lstat()))
    item=os.stat(name,dir_fd=records,follow_symlinks=False)
    check(item.st_nlink==1 and item.st_mode & 0o777==0o600 and os.path.samestat(item,os.fstat(receipt)))
    check(os.pread(receipt,len(data)+1,0)==data)
    # The outer process must first verify that all writers have stopped.
    # Reserve 65 for a completed npm invocation reporting a normal failure.
    if not success:
        return 65 if code>0 else 1
    # The outer reaper keeps the sole marker until it has durable evidence.
    return 0

if __name__=="__main__":
    sys.exit(supervise())

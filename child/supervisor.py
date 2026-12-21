"""Linux x64 private trial. Only the outer reaper may certify a stopped writer tree."""
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys

here=Path(__file__).resolve().parent
home=Path(os.environ["HOME"])
root=home/"extensions"
records=home/"records"
marker=records/".dependency-running"
libc=ctypes.CDLL(None,use_errno=True)
flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
ids=("local-acceptance","local-acceptance-more")

def check(ok):
    if not ok:
        raise ValueError("unverified attempt")

def exists(p):
    try:
        p.lstat()
        return True
    except FileNotFoundError:
        return False

def key(st):
    return [st.st_dev,st.st_ino]

def private(p):
    st=p.lstat()
    check(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and st.st_mode&0o077==0)
    return key(st)

def validate():
    check(sys.platform=="linux" and os.uname().machine=="x86_64")
    check(home.parent.name=="lab-homes" and re.fullmatch(r"trial-[a-z0-9_]+",home.name))
    check(home.resolve()==home)
    for folder in (home,root,records):
        private(folder)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def encoded(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()

def read(p):
    st=p.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1)
    check(st.st_mode&0o777==0o600 and 0<st.st_size<=8192)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        check(os.path.samestat(st,os.fstat(fd)))
        data=os.read(fd,8193)
        check(len(data)==st.st_size)
        return data
    finally:
        os.close(fd)

def fingerprint(p):
    result=[]
    def walk(entry,depth):
        st=entry.lstat()
        check(depth<=24 and len(result)<4096 and st.st_uid==os.getuid())
        item=[str(entry.relative_to(p)),key(st),st.st_mode,st.st_nlink,st.st_mtime_ns]
        result.append(item)
        if stat.S_ISDIR(st.st_mode):
            for sub in sorted(entry.iterdir()):
                walk(sub,depth+1)
        else:
            check(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=8388608)
            item.append(sha(entry.read_bytes()))
    walk(p,0)
    return sha(encoded(result))

def failed_marker(name):
    check(name in ids)
    return records/(".dependency-failed-"+name)

def ready_marker(name):
    check(name in ids)
    return records/(".dependency-ready-"+name)

def pending_marker(name):
    paths=[p for p in (failed_marker(name),ready_marker(name)) if exists(p)]
    check(len(paths)<=1)
    return paths[0] if paths else None

def parse_marker(path=marker):
    raw=read(path)
    data=json.loads(raw)
    check(data["version"]==2 and data["root"]==private(root))
    check(re.fullmatch("[a-f0-9]{32}",data["ticket"]))
    check(type(data["supervisor"]) is int and data["supervisor"]>1)
    check(json.dumps(data,sort_keys=True).encode()==raw)
    check(set(data)=={"version","root","supervisor","ticket","stage"})
    match=re.fullmatch(r"[.]disabled-stage-([0-9a-f]{64})-[a-zA-Z0-9]{6}",data["stage"])
    check(match)
    [name]=[x for x in ids if sha(x.encode())==match[1]]
    return data,name

class Attempt:
    def __init__(self,data,name,path=marker):
        check(path==marker or path==pending_marker(name))
        self.marker=path
        self.data=data
        self.name=name
        self.ticket=data["ticket"]
        self.slot=records/sha(name.encode())
        self.active=self.slot/"record"
        self.history=self.slot/"history"
        self.stage=root/data["stage"]
        self.box=self.history/("interrupted-"+self.ticket)
        self.receipt=self.box/"settled.json"
        for folder in (self.slot,self.history):
            private(folder)
        check(not exists(self.slot/"rotation"))

    def observe(self):
        check(parse_marker(self.marker)==(self.data,self.name))
        box_key=private(self.box)
        entries={p.name for p in self.box.iterdir()}
        check(entries<={"stage","journal","settled.json"})
        packed="stage" in entries
        moved="journal" in entries
        check(not moved or packed)
        check(exists(self.stage)!=packed)
        stage=self.box/"stage" if packed else self.stage
        journal=self.box/"journal" if moved else self.active
        if moved and exists(self.active):
            private(self.active)
            check(not list(self.active.iterdir()))
        private(journal)
        private(stage)
        read(journal/"0.json")
        response=subprocess.run([node,str(here/"inspect.mjs"),self.name,self.ticket],
             cwd=here,timeout=12,capture_output=True,check=True)
        names=json.loads(response.stdout)
        check(names["stage"]==self.data["stage"] and names["targetName"]==self.name)
        return dict(version=1,state="descendants-drained",ticket=self.ticket,plugin=self.name,
                    root=private(root),records=private(records),slot=private(self.slot),
                    owner=sha(read(self.slot/"owner.json")),history=private(self.history),box=box_key,
                    marker=[key(self.marker.lstat()),sha(read(self.marker))],
                    stage=[key(stage.lstat()),fingerprint(stage)],
                    journal=[key(journal.lstat()),fingerprint(journal)])

    def completed_proof(self,proof,journal):
        return dict(proof,version=2,state="npm-complete",frame=sha(read(journal/"0.json")))

    def certify(self,completed):
        check(not exists(self.box) and exists(self.active) and exists(self.stage))
        self.box.mkdir(mode=0o700)
        sync(self.history)
        proof=self.observe()
        if completed:
            proof=self.completed_proof(proof,self.active)
        fd=os.open(self.receipt,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            body=encoded(dict(proof=proof,digest=sha(encoded(proof))))
            check(os.write(fd,body)==len(body))
            os.fsync(fd)
        finally:
            os.close(fd)
        sync(self.box)

    def verify(self):
        saved=read(self.receipt)
        proof=self.observe()
        completed=json.loads(saved)["proof"]["version"]==2
        if self.marker!=marker:
            check(completed==(self.marker==ready_marker(self.name)))
        if completed:
            journal=self.box/"journal" if exists(self.box/"journal") else self.active
            proof=self.completed_proof(proof,journal)
        check(saved==encoded(dict(proof=proof,digest=sha(encoded(proof)))))
        return proof

def sync(folder):
    fd=os.open(folder,flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def move(source,dest,expected,source_parent,dest_parent,confirm=None):
    with_fd=os.open(source.parent,flags)
    try:
        to_fd=os.open(dest.parent,flags)
        try:
            check(key(os.fstat(with_fd))==source_parent and key(os.fstat(to_fd))==dest_parent)
            check(key(os.stat(source.name,dir_fd=with_fd,follow_symlinks=False))==expected)
            check(not exists(dest))
            if confirm:
                confirm()
            if libc.renameat2(with_fd,os.fsencode(source.name),to_fd,os.fsencode(dest.name),1)!=0:
                raise OSError(ctypes.get_errno(),"no-replace rename failed")
            os.fsync(to_fd)
            os.fsync(with_fd)
            check(not exists(source) and key(dest.lstat())==expected)
        finally:
            os.close(to_fd)
    finally:
        os.close(with_fd)

def recover(attempt):
    first=attempt.verify()
    def confirm():
        check(attempt.verify()==first)
    for name,src,parent in (("stage",attempt.stage,"root"),("journal",attempt.active,"slot")):
        dst=attempt.box/name
        if not exists(dst):
            confirm()
            move(src,dst,first[name][0],first[parent],first["box"])
    confirm()
    if not exists(attempt.active):
        attempt.active.mkdir(mode=0o700)
        sync(attempt.slot)
    confirm()
    # This is the only step that lifts the gate. No files are unlinked.
    move(attempt.marker,attempt.box/"marker",first["marker"][0],first["records"],first["box"])

# Advisory only. Neither quiet time nor an observation failure proves quiescence.
def stage_write_seen(stage_fd):
    import select
    import struct
    import time

    modify, moved_to, create = 0x02, 0x80, 0x100
    invalid = 0x400 | 0x800 | 0x2000 | 0x4000 | 0x8000  # self delete/move, unmount, overflow, ignored
    is_dir = 0x40000000
    event = struct.Struct("=iIII")
    deadline = time.monotonic() + 0.5
    held = {}
    remaining = 4096
    notify = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    check(notify >= 0)

    def watch(fd, depth):
        nonlocal remaining
        check(depth <= 24 and len(held) < 128 and time.monotonic() < deadline)
        # Watch an opened directory, never a name supplied by a directory entry.
        wd = libc.inotify_add_watch(notify, os.fsencode(f"/proc/self/fd/{fd}"),
                                    modify | moved_to | create | invalid)
        check(wd >= 0)
        if wd in held:
            return
        held[wd] = os.dup(fd), depth
        with os.scandir(fd) as entries:
            for entry in entries:
                remaining -= 1
                check(remaining >= 0 and time.monotonic() < deadline)
                if entry.is_dir(follow_symlinks=False):
                    descend(fd, entry.name, depth)

    def descend(parent, name, depth):
        child = os.open(name, flags, dir_fd=parent)
        try:
            st = os.fstat(child)
            check(st.st_dev == os.fstat(stage_fd).st_dev and st.st_uid == os.getuid())
            watch(child, depth + 1)
        finally:
            os.close(child)

    try:
        watch(stage_fd, 0)
        poll = select.poll()
        poll.register(notify, select.POLLIN)
        while time.monotonic() < deadline:
            if not poll.poll(max(0, int((deadline-time.monotonic()) * 1000))):
                break
            data = os.read(notify, 65536)
            pos = 0
            while pos < len(data):
                wd, mask, _, size = event.unpack_from(data, pos)
                pos += event.size
                check(wd in held and not mask & invalid)
                if mask & is_dir and mask & (create | moved_to):
                    parent, depth = held[wd]
                    descend(parent, data[pos:pos+size].split(b"\0", 1)[0], depth)
                elif mask & modify and not mask & is_dir:
                    return True
                pos += size
        return False
    finally:
        os.close(notify)
        for fd, _ in held.values():
            os.close(fd)

def write_observation(attempt, root_fd):
    uncertain = "stop-unconfirmed"
    try:
        check(attempt.marker == marker and not pending_marker(attempt.name))
        fd = os.open(attempt.data["stage"], flags, dir_fd=root_fd)
        try:
            def binding():
                check(not exists(attempt.box) and not exists(attempt.slot/"rotation"))
                check(parse_marker() == (attempt.data, attempt.name))
                check(private(root) == key(os.fstat(root_fd)))
                check(private(attempt.stage) == key(os.fstat(fd)))
                journal = private(attempt.active)
                raw = read(attempt.active/"0.json")
                frame = json.loads(raw)
                data = frame["data"]
                body = json.dumps(data, separators=(",",":"), ensure_ascii=False).encode()
                check(frame["digest"] == sha(body) and data["phase"] == "preparing")
                base = data["base"]
                check(base["names"]["targetName"] == attempt.name)
                check(base["names"]["stage"] == attempt.data["stage"])
                for field, pair in (("root", private(root)), ("journal", journal),
                                    ("stageKey", key(os.fstat(fd)))):
                    check(base[field] == "%d:%d" % tuple(pair))
                return key(marker.lstat()), raw
            before = binding()
            if stage_write_seen(fd) and binding() == before:
                return "stage-write-observed"
        finally:
            os.close(fd)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        pass
    return uncertain

def pending_archives(requested):
    # The root lock is held. A rotation is a stop signal, never evidence
    # that the caller owns a ticket or that an archive can be resumed.
    pending = []
    for name in ids if requested is None else (requested,):
        slot = records / sha(name.encode())
        if not exists(slot):
            continue
        slot_fd = os.open(slot, flags)
        try:
            check(key(os.fstat(slot_fd)) == private(slot))
            try:
                gate = os.stat("rotation", dir_fd=slot_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            check(stat.S_ISDIR(gate.st_mode) and gate.st_uid == os.getuid() and not gate.st_mode & 0o077)
            pending.append(name)
        finally:
            os.close(slot_fd)
    return pending

def verify_idle_journals(requested):
    # Still under the root lock, after marker and rotation checks. Missing
    # slots are unused. A missing record directory in an existing slot is not.
    for name in ids if requested is None else (requested,):
        slot = records / sha(name.encode())
        if not exists(slot):
            continue
        identity = private(slot)
        journal = private(slot / "record")
        response = subprocess.run(
            [node, "--no-global-search-paths", str(here / "inspect.mjs"), name, "--idle"],
            cwd=here, timeout=12, capture_output=True, check=True,
        )
        check(json.loads(response.stdout) == {"state": "clear"})
        check(private(slot) == identity and private(slot / "record") == journal)

def control(action):
    fd=os.open(root,flags)
    try:
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return dict(state="busy")
        check(key(os.fstat(fd))==private(root))
        requested=sys.argv[2] if len(sys.argv)>2 else None
        check(requested is None or requested in ids)
        path=marker
        if not exists(path):
            pending=[name for name in ids if pending_marker(name)]
            if not pending:
                # Older trials may have lost their marker while keeping a stage.
                if any(p.name.startswith((".disabled-stage-", ".backup-")) for p in root.iterdir()):
                    result = dict(state="no-completion-proof")
                    if action == "diagnose":
                        result["observation"] = "stop-unconfirmed"
                    return result
                archives = pending_archives(requested)
                if archives:
                    return dict(state="archive-pending", dependency="no-pending-marker", plugins=archives)
                verify_idle_journals(requested)
                check(key(os.fstat(fd)) == private(root))
                return dict(state="clear")
            if requested is None:
                if len(pending)>1:
                    return dict(state="select-plugin",plugins=pending)
                requested=pending[0]
            check(requested in pending)
            path=pending_marker(requested)
        try:
            data,name=parse_marker(path)
        except Exception:
            return dict(state="invalid-or-legacy-marker")
        check(requested is None or name==requested)
        attempt=Attempt(data,name,path)
        if not exists(attempt.box):
            result = dict(state="no-completion-proof")
            if action == "diagnose":
                result["observation"] = write_observation(attempt, fd)
            return result
        private(attempt.box)
        if action == "diagnose" and not exists(attempt.receipt):
            return dict(state="hold", observation="stop-unconfirmed")
        attempt.verify()
        if action=="diagnose":
            resuming=exists(attempt.box/"stage")
            return dict(state="resumable" if resuming else "eligible",plugin=name,ticket=attempt.ticket)
        check(sys.argv[2:]==[name,attempt.ticket])
        recover(attempt)
        return dict(state="archived",plugin=name,ticket=attempt.ticket)
    finally:
        os.close(fd)

def witness(fd):
    check(3<=fd<=255 and key(os.fstat(fd))==private(root))
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    check(signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL)
    check(libc.prctl(36,1,0,0,0)==0)
    enabled=ctypes.c_int()
    check(libc.prctl(37,ctypes.byref(enabled),0,0,0)==0 and enabled.value==1)
    stage=Path.cwd().parent
    check(stage.parent==root and stage.name.startswith(".disabled-stage-"))
    check(not exists(marker))
    ticket=secrets.token_hex(16)
    child=subprocess.Popen([sys.executable,"-I","-S",str(here/"monitor.py"),str(fd),ticket,*sys.argv[2:]],
                           pass_fds=(fd,))
    code=child.wait()
    adopted=False
    while True:
        try:
            os.waitpid(-1,0)
            adopted=True
        except ChildProcessError:
            break
    if not exists(marker):
        return 1
    # The receipt certifies quiescence, never installation success.
    data,name=parse_marker()
    check(data["ticket"]==ticket and data["supervisor"]==child.pid and data["stage"]==stage.name)
    check(key(os.fstat(fd))==private(root))
    attempt=Attempt(data,name)
    completed=code==0 and not adopted
    attempt.certify(completed)
    # Interrupted supervision still holds the whole root. Completion is not
    # publication authority. The scoped marker stays until the prepared frame.
    if code in (0,65) and not adopted:
        first=attempt.verify()
        check(not pending_marker(name))
        dest=ready_marker(name) if completed else failed_marker(name)
        move(marker,dest,first["marker"][0],first["records"],first["records"],
             lambda: check(attempt.verify()==first))
        check(Attempt(data,name,dest).verify()==first)
    return 0 if completed else 1

def accept_prepared(name,stage):
    # Private continuation, called synchronously with the installer's lock
    # descriptor only after the shared JS journal verified its prepared tree.
    check(not exists(marker) and pending_marker(name)==ready_marker(name))
    check(key(os.fstat(3))==private(root))
    fcntl.flock(3,fcntl.LOCK_EX|fcntl.LOCK_NB)
    path=ready_marker(name)
    data,owner=parse_marker(path)
    check(owner==name and data["stage"]==stage)
    a=Attempt(data,name,path)
    check(private(a.box) and {p.name for p in a.box.iterdir()}=={"settled.json"})
    saved=read(a.receipt)
    proof=json.loads(saved)["proof"]
    check(saved==encoded(dict(proof=proof,digest=sha(encoded(proof)))))
    check(proof["version"]==2 and proof["state"]=="npm-complete")
    check(proof["plugin"]==name and proof["ticket"]==a.ticket)
    for label,folder in (("root",root),("slot",a.slot),("records",records),
                         ("history",a.history),("box",a.box)):
        check(proof[label]==private(folder))
    check(proof["stage"][0]==private(a.stage) and proof["journal"][0]==private(a.active))
    check(proof["owner"]==sha(read(a.slot/"owner.json")))
    check(proof["marker"]==[key(path.lstat()),sha(read(path))])
    check({p.name for p in a.active.iterdir()}=={"0.json","1.json"})
    first=read(a.active/"0.json")
    check(sha(first)==proof["frame"])
    prior=json.loads(first)["data"]
    next_frame=read(a.active/"1.json")
    prepared=json.loads(next_frame)["data"]
    check(prior["phase"]=="preparing" and prepared["phase"]=="prepared")
    check(prior["base"]==prepared["base"] and prior["base"]["names"]["stage"]==stage)
    check(prepared["prepared"]["dir"]==prior["base"]["stageKey"])
    accepted=a.box/"accepted"
    def confirm(current):
        check(read(a.receipt)==saved)
        check(read(a.active/"0.json")==first and read(a.active/"1.json")==next_frame)
        check(proof["owner"]==sha(read(a.slot/"owner.json")))
        check(proof["stage"][0]==private(a.stage) and proof["journal"][0]==private(a.active))
        check(proof["marker"]==[key(current.lstat()),sha(read(current))])
    move(path,accepted,proof["marker"][0],proof["records"],proof["box"],lambda: confirm(path))
    confirm(accepted)

def preflight():
    import runpy
    import shutil
    validate()
    check(sys.version_info>=(3,10))
    check(sys.flags.isolated and sys.flags.no_site)
    check(sys.platform=="linux" and os.uname().machine=="x86_64")
    check(callable(libc.renameat2) and callable(fcntl.flock))
    check(libc.prctl(36,1,0,0,0)==0)
    enabled=ctypes.c_int()
    check(libc.prctl(37,ctypes.byref(enabled),0,0,0)==0 and enabled.value==1)
    check(callable(runpy.run_path(str(here/"monitor.py"))["supervise"]))
    check(os.path.isabs(node) and os.access(node,os.X_OK) and shutil.which("npm"))
    print("ready")

if __name__=="__main__":
    node=sys.argv.pop(1)
    action=sys.argv[1]
    if action=="check":
        preflight()
    elif action=="accept-prepared":
        validate()
        accept_prepared(*sys.argv[2:])
    elif action in ("diagnose","recover"):
        try:
            check(len(sys.argv)==4 if action=="recover" else len(sys.argv) in (2,3))
            validate()
            result=control(action)
        except Exception:
            result=dict(state="hold")
        print(json.dumps(result))
    else:
        validate()
        sys.exit(witness(int(action)))

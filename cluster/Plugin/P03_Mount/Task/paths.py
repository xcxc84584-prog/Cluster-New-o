"""Conservative virtual path resolver for trusted local workspaces.
Not an OS sandbox. Concurrent external path replacement is not certified safe.
"""
import os, re, stat
from pathlib import Path
from ....contracts import fail
ALIAS=re.compile(r"^[a-zA-Z0-9_-]{1,48}$")
def split_virtual(value):
    if not isinstance(value,str) or ":/" not in value: fail("PATH_OUT_OF_SCOPE","Expected mount:/relative/path")
    alias,relative=value.split(":/",1)
    parts=relative.split("/") if relative else []
    if not ALIAS.fullmatch(alias) or any(not p or p.lower().startswith(".cluster-") or p in (".","..") or any(ord(c)<32 for c in p) or '~' in p or any(c in p for c in '\\:\x00<>|?*"') or p.endswith((".", " ")) or p.split(".")[0].rstrip(" ").upper() in {"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10)),*(f"{prefix}{i}" for prefix in ("COM","LPT") for i in "¹²³"),"CONIN$","CONOUT$"} for p in parts):
        fail("PATH_OUT_OF_SCOPE","Invalid virtual path")
    return alias.lower(), parts
def checked_stat(p):
    st=p.lstat()
    if stat.S_ISLNK(st.st_mode) or getattr(st,"st_file_attributes",0)&0x400:
        fail("PATH_OUT_OF_SCOPE","Links and reparse points are prohibited")
    if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
        fail("PATH_OUT_OF_SCOPE","Hard-linked files are prohibited")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        fail("PATH_OUT_OF_SCOPE","Special files are prohibited")
    return st
def mount_root(raw):
    if not isinstance(raw,str): fail("INVALID_ARGUMENT","Mount path must be a string")
    p=Path(raw)
    if not p.is_absolute() or raw.startswith(("\\\\","//")): fail("PATH_OUT_OF_SCOPE","Only local absolute paths are allowed")
    for item in reversed([p,*p.parents]): checked_stat(item)
    if not p.is_dir(): fail("INVALID_ARGUMENT","Mount must be a directory")
    return p.resolve()
def resolve(db,value,missing=False):
    alias,parts=split_virtual(value)
    row=db.execute("SELECT path,dev,ino FROM mounts WHERE alias=?",(alias,)).fetchone()
    if not row: fail("RESOURCE_NOT_FOUND","Mount unavailable")
    p=Path(row[0])
    for item in reversed([p,*p.parents]): checked_stat(item)
    st=checked_stat(p)
    if (st.st_dev,st.st_ino)!=(row[1],row[2]): fail("PATH_OUT_OF_SCOPE","Mount identity changed")
    for i,part in enumerate(parts):
        p=p/part
        try: checked_stat(p)
        except FileNotFoundError:
            if missing and i==len(parts)-1: break
            fail("RESOURCE_NOT_FOUND","Resource unavailable")
    # Case-normalize policy keys on Windows to avoid case alias bypass.
    key="/".join(parts)
    return alias,os.path.normcase(key).replace("\\","/"),p

def read_checked(p,limit):
    """Bounded read with no-follow leaf and identity verification."""
    before=checked_stat(p)
    if not stat.S_ISREG(before.st_mode):fail("RESOURCE_NOT_FOUND","File unavailable")
    fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as stream:
        after=os.fstat(stream.fileno())
        if not stat.S_ISREG(after.st_mode) or (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino) or after.st_nlink!=1:
            fail("PATH_OUT_OF_SCOPE","File identity changed")
        raw=stream.read(limit+1)
        final=os.fstat(stream.fileno())
        if (after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=(final.st_size,final.st_mtime_ns,final.st_ctime_ns):
            fail("VERSION_CONFLICT","File changed during read")
    if len(raw)>limit:fail("RESOURCE_TOO_LARGE","File exceeds size limit")
    return raw

def sync_directory(path):
    # POSIX durability for directory namespace changes; Windows has no portable directory fsync.
    if os.name!="nt":
        fd=os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0)|getattr(os,"O_NOFOLLOW",0))
        try:os.fsync(fd)
        finally:os.close(fd)

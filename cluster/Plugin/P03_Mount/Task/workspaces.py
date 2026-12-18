"""Account workspace references; only the local operator can grant a physical mount."""
import uuid
from ....contracts import fail,valid_mask,decision,ClusterError
from ....audit import Chain
from .paths import ALIAS,resolve,split_virtual

def initialize(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS account_mounts(account_id TEXT NOT NULL,alias TEXT NOT NULL,PRIMARY KEY(account_id,alias));
    CREATE TABLE IF NOT EXISTS account_policies(account_id TEXT NOT NULL,alias TEXT NOT NULL,key TEXT NOT NULL,mask INTEGER NOT NULL,PRIMARY KEY(account_id,alias,key));
    CREATE TABLE IF NOT EXISTS account_policy_versions(account_id TEXT PRIMARY KEY,version INTEGER NOT NULL);
    """)
def version(db,aid):
    row=db.execute("SELECT version FROM account_policy_versions WHERE account_id=?",(aid,)).fetchone()
    return row[0] if row else 1
def bump(db,aid):
    db.execute("INSERT INTO account_policy_versions VALUES(?,2) ON CONFLICT(account_id) DO UPDATE SET version=version+1",(aid,))
def release(db,aid,alias=None):
    for table in ("account_mounts","account_policies"):
        db.execute("DELETE FROM "+table+" WHERE account_id=?"+(" AND alias=?" if alias else ""),(aid,alias) if alias else (aid,))
    bump(db,aid)
def release_mount(db,alias):
    for (aid,) in db.execute("SELECT account_id FROM account_mounts WHERE alias=?",(alias,)).fetchall():release(db,aid,alias)
def grant(db,aid,alias,revoke=False):
    if not isinstance(aid,str) or not isinstance(alias,str) or not ALIAS.fullmatch(alias):fail("INVALID_ARGUMENT","Invalid account or alias.")
    # Account ID must already exist and be active; never infer it from display name.
    if not db.execute("SELECT 1 FROM accounts WHERE id=? AND expired=0",(aid,)).fetchone():fail("RESOURCE_NOT_FOUND","Active account unavailable.")
    alias=alias.lower()
    if not db.execute("SELECT 1 FROM mounts WHERE alias=?",(alias,)).fetchone():fail("RESOURCE_NOT_FOUND","Mount unavailable.")
    with db:
        if revoke:release(db,aid,alias)
        else:
            cursor=db.execute("INSERT OR IGNORE INTO account_mounts VALUES(?,?)",(aid,alias))
            if cursor.rowcount:bump(db,aid)
    c=Chain(db,aid,uuid.uuid4().hex,"ACCOUNT_MOUNT")
    c.event("MT_ACCOUNT_GRANT","Local operator revoked account mount" if revoke else "Local operator granted account mount",visibility=3,kind="CHAIN_START")
    c.end(visibility=3)
    return {"alias":alias,"account_id":aid,"policy_version":version(db,aid),"granted":not revoke}
def effective(db,aid,alias,key):
    while True:
        row=db.execute("SELECT mask FROM account_policies WHERE account_id=? AND alias=? AND key=?",(aid,alias,key)).fetchone()
        if row:return row[0],key
        if not key:return 0,None
        key=key.rpartition("/")[0]
def command(db,aid,req):
    if not isinstance(req,dict):fail("INVALID_ARGUMENT","Expected command object.")
    r,f,t=req.get("root"),req.get("father"),req.get("child");o=req.get("options",{})
    c=Chain(db,aid,uuid.uuid4().hex,"ACCOUNT_WORKSPACE")
    c.event("CLI_T001","Account workspace request received",visibility=1,kind="CHAIN_START")
    try:
        if not all(isinstance(x,str) and x for x in (r,f,t)) or not isinstance(o,dict):fail("INVALID_ARGUMENT","Invalid workspace command.")
        if (r,f)==("read","mount"):
            out=[{"alias":a,"path":a+":/"} for (a,) in db.execute("SELECT alias FROM account_mounts WHERE account_id=? ORDER BY alias",(aid,))]
        elif (r,f) in (("read","permission"),("read","folder"),("write","permission")):
            alias,_=split_virtual(t)
            if not db.execute("SELECT 1 FROM account_mounts WHERE account_id=? AND alias=?",(aid,alias)).fetchone():fail("RESOURCE_NOT_FOUND","Account mount unavailable.")
            alias,key,p=resolve(db,t)
            if (r,f)==("read","folder"):
                if not p.is_dir():fail("INVALID_ARGUMENT","Expected folder.")
                out=[]
                for item in p.iterdir():
                    v=alias+":/"+"/".join(filter(None,[key,item.name]))
                    try:_,_,q=resolve(db,v)
                    except (OSError,ValueError,ClusterError):continue
                    out.append({"path":v,"kind":"folder" if q.is_dir() else "file"})
                    if len(out)>=500:break
            elif r=="read":
                mask,source=effective(db,aid,alias,key)
                out={"mask":mask,"source":source,"policy_version":version(db,aid),"rights":{k:decision(mask,k) for k in "RWXD"}}
            else:
                if set(o)-{"mask","expected_version","cascade"} or not valid_mask(o.get("mask")):fail("MASK_INVALID","Invalid permission mask.")
                if type(o.get("expected_version")) is not int or o["expected_version"]!=version(db,aid):fail("POLICY_VERSION_CONFLICT","Permission version changed.")
                with db:
                    db.execute("INSERT INTO account_policies VALUES(?,?,?,?) ON CONFLICT(account_id,alias,key) DO UPDATE SET mask=excluded.mask",(aid,alias,key,o["mask"]))
                    if o.get("cascade") is True:
                        for (k,) in db.execute("SELECT key FROM account_policies WHERE account_id=? AND alias=?",(aid,alias)).fetchall():
                            if k!=key and (not key or k.startswith(key+"/")):db.execute("DELETE FROM account_policies WHERE account_id=? AND alias=? AND key=?",(aid,alias,k))
                    bump(db,aid)
                c.event("PM_T004","Account policy saved",visibility=3)
                out={"policy_version":version(db,aid)}
        else:fail("ACCESS_DENIED","Account commands only manage assigned mount permissions; local operator grants mounts.")
        c.end(visibility=1)
        return out
    except Exception as e:
        if not isinstance(e,ClusterError):
            if not isinstance(e,OSError):raise
            e=ClusterError("IO_ERROR","Workspace filesystem unavailable.")
        c.event("ST_T010","Account workspace request rejected","ERROR",3,e.code)
        c.end("ERROR",3,e.code)
        raise e

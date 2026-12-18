import base64, hashlib, json, os, sqlite3, tempfile, time, uuid
from pathlib import Path
from ..contracts import *
from ..paths import *
from ..audit import Chain, canonical
from ..Linker.L05_Log.queries import owner_logs, admin_logs
from ..Plugin.P07_UnifiedLog.Task.storage import initialize as initialize_logs
from ..Plugin.P03_Mount.Task import workspaces
LIMIT=8*1024*1024
def digest(data): return hashlib.sha256(data).hexdigest()
class Core:
    def __init__(self,state):
        self.state=Path(state).resolve(); self.state.mkdir(parents=True,exist_ok=True)
        self.db=sqlite3.connect(self.state/"cluster.sqlite3")
        self.db.execute("PRAGMA journal_mode=WAL"); self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS mounts(alias TEXT PRIMARY KEY,path TEXT,dev INTEGER,ino INTEGER);
        CREATE TABLE IF NOT EXISTS policies(alias TEXT,key TEXT,mask INTEGER,PRIMARY KEY(alias,key));
        CREATE TABLE IF NOT EXISTS meta(version INTEGER);
        INSERT INTO meta SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM meta);
        CREATE TABLE IF NOT EXISTS operations(actor TEXT,id TEXT,hash TEXT,status TEXT,result TEXT,PRIMARY KEY(actor,id));
        CREATE TABLE IF NOT EXISTS mutation_journal(actor TEXT,id TEXT,target TEXT,kind TEXT,expected_hash TEXT,dev INTEGER,ino INTEGER,artifact TEXT,result TEXT,PRIMARY KEY(actor,id));
        CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,actor TEXT,op TEXT,hash TEXT,version INTEGER,status TEXT,expires REAL);
        """)
        initialize_logs(self.db)
        workspaces.initialize(self.db)
        self.recover_mutations()
    def recover_mutations(self):
        # Never repeat a filesystem write after a crash. Recover only a uniquely
        # identifiable published inode with the exact expected bytes.
        rows=self.db.execute("SELECT o.actor,o.id,j.target,j.kind,j.expected_hash,j.dev,j.ino,j.artifact,j.result FROM operations o LEFT JOIN mutation_journal j ON j.actor=o.actor AND j.id=o.id WHERE o.status='COMMITTING'").fetchall()
        for actor,op,target,kind,expected,dev,ino,artifact,result in rows:
            proven=False
            if target and ino:
                try:
                    _,_,p=resolve(self.db,target,missing=True)
                    candidate=p.parent/artifact if kind=="delete" else p
                    if kind=="delete" and p.exists():raise ValueError()
                    st=checked_stat(candidate)
                    proven=(st.st_dev,st.st_ino)==(dev,ino) and digest(read_checked(candidate,LIMIT))==expected
                except (ClusterError,OSError,ValueError):pass
            with self.db:
                self.db.execute("UPDATE operations SET status=?,result=? WHERE actor=? AND id=?",("DONE" if proven else "UNKNOWN",result if proven else "null",actor,op))
            # Resolve scoped actor for correct per-account projections, including expired credentials.
            account=None
            if actor.startswith("agent:") and self.db.execute("SELECT 1 FROM sqlite_master WHERE name='agent_tokens'").fetchone():
                account=self.db.execute("SELECT account_id FROM agent_tokens WHERE id=?",(actor,)).fetchone()
            c=Chain(self.db,account[0] if account else actor,op,"RECOVERY")
            c.event("FILE_RECOVERY","Prior mutation verified" if proven else "Prior mutation outcome requires reconciliation",status="OK" if proven else "ERROR",visibility=3,error=None if proven else "COMMIT_UNCERTAIN",kind="CHAIN_START")
            c.end("OK" if proven else "ERROR",3,None if proven else "COMMIT_UNCERTAIN")
    def record_mutation(self,actor,op,target,kind,expected,st,artifact,out):
        with self.db:
            self.db.execute("INSERT INTO mutation_journal VALUES(?,?,?,?,?,?,?,?,?)",(actor,op,target,kind,expected,st.st_dev,st.st_ino,artifact,canonical(out)))
    def version(self): return self.db.execute("SELECT version FROM meta").fetchone()[0]
    def bump(self): self.db.execute("UPDATE meta SET version=version+1")
    def permission(self,alias,key):
        while True:
            row=self.db.execute("SELECT mask FROM policies WHERE alias=? AND key=?",(alias,key)).fetchone()
            if row: return row[0],key
            if not key: return 0,None
            key=key.rpartition("/")[0]
    def scoped_permission(self,scope,alias,key):
        return workspaces.effective(self.db,scope,alias,key) if scope else self.permission(alias,key)
    def scoped_version(self,scope):
        return workspaces.version(self.db,scope) if scope else self.version()
    def verify_grant(self,scope,target):
        if scope:
            alias,_=split_virtual(target)
            if not self.db.execute("SELECT 1 FROM account_mounts WHERE account_id=? AND alias=?",(scope,alias)).fetchone():
                fail("RESOURCE_NOT_FOUND","Account mount unavailable.")
    def auth(self,c,alias,key,right,actor,op,reqhash,scope=None,create_key=None):
        mask,source=self.scoped_permission(scope,alias,key); d=decision(mask,right)
        if create_key is not None:
            target_decision=decision(self.scoped_permission(scope,alias,create_key)[0],right)
            if target_decision=="DENY" or d=="DENY":d="DENY"
            elif target_decision=="REQUEST" or d=="REQUEST":d="REQUEST"
        if d=="DENY":
            c.event("PM_T006","Permission denied","DENIED",3,"PERMISSION_DENIED")
            fail("PERMISSION_DENIED",f"{right} permission denied",next_argv=["cluster","read","permission",alias+":/"+key])
        if d=="REQUEST":
            row=self.db.execute("SELECT id,status,version,expires FROM approvals WHERE actor=? AND op=? AND hash=? ORDER BY rowid DESC LIMIT 1",(actor,op,reqhash)).fetchone()
            if row and row[1] in ("DENIED","USED"): fail("APPROVAL_DENIED","Owner denied approval")
            if not row or row[2]!=self.scoped_version(scope) or row[3]<time.time():
                aid=uuid.uuid4().hex
                with self.db:
                    self.db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?)",(aid,actor,op,reqhash,self.scoped_version(scope),"PENDING",time.time()+600))
                    if scope:self.db.execute("INSERT INTO approval_context VALUES(?,?,?,?)",(aid,scope,alias+":/"+(create_key if create_key is not None else key),right))
                row=(aid,"PENDING",self.scoped_version(scope),time.time()+600)
            if row[1]!="APPROVED":
                c.event("PM_T007","Waiting for Owner approval","WAIT",3)
                fail("APPROVAL_REQUIRED","Owner approval required",approval_id=row[0],operation_id=op)
            with self.db: self.db.execute("UPDATE approvals SET status='USED' WHERE id=?",(row[0],))
            c.event("PM_T007","Owner approval validated",visibility=3)
        c.event("PM_T006","Permission verified")
    def execute(self,actor,req,scope=None):
        op=req.get("operation_id") or uuid.uuid4().hex
        # Public inputs may not determine actor, event destinations or event messages.
        if not isinstance(op,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}",op): fail("INVALID_ARGUMENT","Invalid operation ID")
        r,f,target=req.get("root"),req.get("father"),req.get("child")
        opts=req.get("options",{})
        if not isinstance(opts,dict): fail("INVALID_ARGUMENT","Options must be an object")
        h=digest(canonical([r,f,target,opts]).encode())
        audit=2 if actor=="admin" else 3 if r in ("write","delete","exec") else 1
        chain=Chain(self.db,scope or actor,op,{"read":"EC-03","write":"EC-04","delete":"EC-07","search":"EC-13"}.get(r,"EC-01"))
        chain.session=actor if scope else None
        chain.visibility_floor=audit
        chain.event("CLI_T001","Command received",visibility=audit,kind="CHAIN_START")
        try:
            if r not in REGISTRY: fail("CLI_ROOT_UNKNOWN","Unknown ROOT",allowed=list(REGISTRY))
            if f not in REGISTRY[r]: fail("CLI_FATHER_UNKNOWN","Unknown FATHER",allowed=list(REGISTRY[r]),next_argv=["cluster","help","command",r])
            if not isinstance(target,str) or not target: fail("CLI_CHILD_REQUIRED","CHILD is required")
            allowed_options={
                ("write","mount"):{"path","account"},("write","permission"):{"mask","expected_version","cascade"},
                ("write","approval"):{"approve"},("write","file"):{"create","data","expected_version"},
                ("delete","file"):{"confirm","expected_version"},("delete","mount"):{"confirm","account"},
                ("search","file"):{"query"},("search","content"):{"query"}
            }.get((r,f),set())
            if set(opts)-allowed_options: fail("CLI_OPTION_UNKNOWN","Unsupported option",allowed=sorted(allowed_options))
            chain.event("CLI_T002","Command validated",visibility=audit)
            if scope:
                if not self.db.execute("SELECT 1 FROM agent_tokens t JOIN accounts a ON a.id=t.account_id JOIN agent_devices d ON d.agent_id=t.id AND d.account_id=t.account_id WHERE t.id=? AND t.account_id=? AND t.revoked=0 AND d.revoked=0 AND t.expires>? AND a.expired=0",(actor,scope,time.time())).fetchone():
                    fail("AUTH_REQUIRED","Scoped agent credential expired or revoked.")
                if actor in ("owner","admin","agent"):fail("ACCESS_DENIED","Scoped identity required.")
                if (r,f) not in {("read","mount"),("read","task"),("read","permission"),("read","file"),("read","folder"),("write","file"),("delete","file"),("search","file"),("search","content"),("help","command"),("help","error"),("help","schema")}:
                    fail("ACCESS_DENIED","Agent command not permitted in scoped session.")
                if f in ("file","folder","permission","content"):self.verify_grant(scope,target)
            old=self.db.execute("SELECT hash,status,result FROM operations WHERE actor=? AND id=?",(actor,op)).fetchone()
            if old:
                if old[0]!=h: fail("OPERATION_CONFLICT","Operation ID payload differs")
                if old[1] in ("UNKNOWN","COMMITTING"): fail("COMMIT_UNCERTAIN","Prior commit state unknown")
                if old[1]=="DONE":
                    chain.end("REPLAY",audit); return {"status":"OK","output":json.loads(old[2]),"operation_id":op,"chain_run_id":chain.run}
            out=self.dispatch(actor,r,f,target,opts,op,h,chain,audit,scope)
            chain.end(visibility=audit)
            return {"status":"OK","output":out,"operation_id":op,"chain_run_id":chain.run}
        except (ClusterError,OSError,sqlite3.Error) as e:
            err=e if isinstance(e,ClusterError) else ClusterError("IO_ERROR","Filesystem or storage operation failed")
            if self.db.execute("SELECT status FROM operations WHERE actor=? AND id=?",(actor,op)).fetchone()==("COMMITTING",):
                with self.db: self.db.execute("UPDATE operations SET status='UNKNOWN' WHERE actor=? AND id=?",(actor,op))
                err=ClusterError("COMMIT_UNCERTAIN","Mutation outcome requires verification")
            chain.event("ST_T010","Command rejected or failed","ERROR",2 if actor=="admin" else 3,err.code)
            chain.end("ERROR",2 if actor=="admin" else 3,err.code)
            return {"status":"ERROR","error":err.as_dict(),"operation_id":op,"chain_run_id":chain.run}
    def intent(self,c,actor,op,h,audit):
        with self.db: self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?)",(actor,op,h,"COMMITTING","null"))
        c.event("FILE_T003","Durable mutation intent",visibility=audit,kind="CHECKPOINT")
    def done(self,actor,op,out):
        with self.db: self.db.execute("UPDATE operations SET status='DONE',result=? WHERE actor=? AND id=?",(canonical(out),actor,op))
        return out
    def dispatch(self,actor,r,f,t,o,op,h,c,audit,scope=None):
        if r=="help":
            return REGISTRY if f=="command" else GUIDES if f=="error" else {"version":1,"shape":"ROOT FATHER CHILD [OPTIONS]"}
        if actor=="admin":
            if r=="read" and f in ("log","chain"): return admin_logs(self.db,None if f=="log" else t)
            fail("ACCESS_DENIED","Administrator can only query audit records")
        if r=="read" and f in ("log","chain"):
            if actor!="owner": fail("ACCESS_DENIED","Local logs are Owner-only")
            return owner_logs(self.db,None if f=="log" else t)
        if r=="read" and f=="task":
            row=self.db.execute("SELECT status,result FROM operations WHERE actor=? AND id=?",(actor,t)).fetchone()
            if not row: fail("RESOURCE_NOT_FOUND","Operation unavailable")
            return {"state":row[0],"result":json.loads(row[1])}
        if r=="read" and f=="mount":
            result=[]
            mounts=self.db.execute("SELECT m.alias,m.path FROM mounts m JOIN account_mounts a ON a.alias=m.alias WHERE a.account_id=?",(scope,)) if scope else self.db.execute("SELECT alias,path FROM mounts")
            for alias,path in mounts:
                if actor=="owner" or decision(self.scoped_permission(scope,alias,"")[0],"R")!="DENY":
                    result.append({"alias":alias,"path":path if actor=="owner" else alias+":/"})
            return result
        if r=="write" and f=="mount":
            if actor!="owner": fail("ACCESS_DENIED","Owner approval required")
            if "account" in o:
                if "path" in o:fail("INVALID_ARGUMENT","Grant an existing mount; omit path.")
                return workspaces.grant(self.db,o["account"],t)
            if not ALIAS.fullmatch(t): fail("INVALID_ARGUMENT","Invalid alias")
            p=mount_root(o.get("path")); s=p.stat()
            if p==self.state or p in self.state.parents or self.state in p.parents: fail("PATH_OUT_OF_SCOPE","Cannot mount service state")
            if self.db.execute("SELECT 1 FROM mounts WHERE alias=?",(t.lower(),)).fetchone(): fail("RESOURCE_EXISTS","Mount alias exists")
            for (existing,) in self.db.execute("SELECT path FROM mounts"):
                ex=Path(existing)
                if p==ex or p in ex.parents or ex in p.parents: fail("PATH_OUT_OF_SCOPE","Overlapping mounts prohibited")
            with self.db:
                self.db.execute("INSERT INTO mounts VALUES(?,?,?,?)",(t.lower(),str(p),s.st_dev,s.st_ino)); self.bump()
            c.event("MT_T003","Mount registered",visibility=3)
            return {"alias":t.lower(),"policy_version":self.version()}
        if r=="delete" and f=="mount":
            if actor!="owner" or o.get("confirm") is not True: fail("ACCESS_DENIED","Owner confirmation required")
            if "account" in o:return workspaces.grant(self.db,o["account"],t,revoke=True)
            t=t.lower()
            with self.db:
                workspaces.release_mount(self.db,t)
                self.db.execute("DELETE FROM mounts WHERE alias=?",(t,)); self.db.execute("DELETE FROM policies WHERE alias=?",(t,)); self.bump()
            return {"unmounted":t}
        if r=="write" and f=="approval":
            if actor!="owner": fail("ACCESS_DENIED","Agent may not approve its own operation")
            if type(o.get("approve")) is not bool: fail("INVALID_ARGUMENT","Provide approve true or false")
            with self.db:
                q=self.db.execute("UPDATE approvals SET status=? WHERE id=? AND actor='agent' AND status='PENDING' AND expires>? AND version=?",("APPROVED" if o["approve"] else "DENIED",t,time.time(),self.version()))
                if q.rowcount!=1: fail("RESOURCE_NOT_FOUND","Pending approval unavailable")
            c.event("PM_T007","Owner approval decision recorded",visibility=3)
            return {"approval_id":t,"approved":o["approve"]}
        if r=="exec": fail("SANDBOX_UNAVAILABLE","OS isolation not yet verified")
        if (r,f) not in {("read","file"),("read","folder"),("read","permission"),("write","permission"),("write","file"),("delete","file"),("search","file"),("search","content")}:
            fail("NOT_IMPLEMENTED","Command reserved, not implemented")
        self.verify_grant(scope,t)
        alias,key,p=resolve(self.db,t,missing=r=="write" and f=="file" and o.get("create") is True)
        c.resource=digest((alias+":/"+key).encode()); c.event("MT_T001","Virtual resource resolved")
        mask,source=self.scoped_permission(scope,alias,key)
        if r=="read" and f=="permission":
            if actor!="owner" and mask==0: fail("RESOURCE_NOT_FOUND","Resource unavailable")
            return {"mask":mask,"source":source,"policy_version":self.scoped_version(scope),"rights":{k:decision(mask,k) for k in "RWXD"}}
        if r=="write" and f=="permission":
            if actor!="owner": fail("ACCESS_DENIED","Only Owner may change permissions")
            if not valid_mask(o.get("mask")): fail("MASK_INVALID","Illegal permission mask")
            if o.get("expected_version")!=self.version(): fail("POLICY_VERSION_CONFLICT","Permission version changed")
            with self.db:
                if o["mask"]!=mask or o.get("cascade") is True:
                    self.db.execute("INSERT OR REPLACE INTO policies VALUES(?,?,?)",(alias,key,o["mask"]))
                    if o.get("cascade") is True:
                        for (k,) in self.db.execute("SELECT key FROM policies WHERE alias=?",(alias,)).fetchall():
                            if k!=key and (not key or k.startswith(key+"/")): self.db.execute("DELETE FROM policies WHERE alias=? AND key=?",(alias,k))
                    self.bump()
            c.event("PM_T004","Policy saved",visibility=3); return {"policy_version":self.version()}
        if r=="read" and f=="folder" or r=="search":
            if actor!="owner": self.auth(c,alias,key,"R",actor,op,h,scope)
            if not p.is_dir(): fail("INVALID_ARGUMENT","Expected folder")
            entries=[]
            for item in (p.iterdir() if r=="read" else p.iterdir()):
                rel="/".join(item.relative_to(p).parts)
                virtual=alias+":/"+"/".join(filter(None,[key,rel]))
                try:
                    aa,kk,pp=resolve(self.db,virtual)
                    if actor!="owner" and decision(self.scoped_permission(scope,aa,kk)[0],"R")!="AUTO": continue
                    if r=="search" and f=="file" and str(o.get("query","")).lower() not in item.name.lower(): continue
                    if r=="search" and f=="content":
                        if not pp.is_file() or str(o.get("query","")).casefold() not in read_checked(pp,LIMIT).decode(errors="replace").casefold(): continue
                    entries.append({"path":virtual,"kind":"folder" if pp.is_dir() else "file"})
                    if len(entries)>=500: break
                except (ClusterError,OSError): continue
            return entries
        right={"read":"R","write":"W","delete":"D"}[r]
        create=r=="write" and o.get("create") is True
        if actor!="owner": self.auth(c,alias,key.rpartition("/")[0] if create else key,right,actor,op,h,scope,key if create else None)
        if not key: fail("PATH_OUT_OF_SCOPE","Cannot mutate mount root")
        if create and p.exists(): fail("RESOURCE_EXISTS","File already exists")
        if not create and not p.is_file(): fail("RESOURCE_NOT_FOUND","File unavailable")
        raw=b""
        if not create:
            raw=read_checked(p,LIMIT)
        ver=digest(raw)
        if r=="read":
            c.event("FILE_T001","Read verified"); return {"content_base64":base64.b64encode(raw).decode(),"version":ver,"bytes":len(raw)}
        if not create and o.get("expected_version")!=ver: fail("VERSION_CONFLICT","Resource version differs")
        if r=="write":
            try: new=base64.b64decode(o.get("data",""),validate=True)
            except Exception: fail("INVALID_ARGUMENT","Invalid base64 input")
            if len(new)>LIMIT: fail("RESOURCE_TOO_LARGE","Input exceeds 8 MiB milestone limit")
        elif o.get("confirm") is not True: fail("INVALID_ARGUMENT","Deletion requires explicit confirmation")
        self.intent(c,actor,op,h,audit)
        if r=="write":
            out={"version":digest(new),"bytes":len(new)}
            fd,tmp=tempfile.mkstemp(prefix=".cluster-",dir=p.parent)
            try:
                with os.fdopen(fd,"wb") as stream:
                    stream.write(new); stream.flush(); os.fsync(stream.fileno())
                self.record_mutation(actor,op,t,"create" if create else "replace",out["version"],checked_stat(Path(tmp)),Path(tmp).name,out)
                # Re-resolve immediately before committing; do not publish partially written files.
                _,_,checked=resolve(self.db,t,missing=create)
                if checked!=p:fail("PATH_OUT_OF_SCOPE","Resource location changed")
                if create:
                    # Hard-link publication provides atomic no-clobber semantics on supported local filesystems.
                    os.link(tmp,p)
                else:
                    if digest(read_checked(p,LIMIT))!=ver:fail("VERSION_CONFLICT","File changed during staging")
                    os.replace(tmp,p)
            finally:
                if os.path.exists(tmp): os.unlink(tmp)
            sync_directory(p.parent)
        else:
            _,_,checked=resolve(self.db,t)
            if checked!=p or digest(read_checked(p,LIMIT))!=ver:fail("VERSION_CONFLICT","File changed before deletion")
            quarantine=p.parent/(".cluster-deleted-"+uuid.uuid4().hex)
            out={"deleted":True,"quarantine_id":quarantine.name}
            self.record_mutation(actor,op,t,"delete",ver,checked_stat(p),quarantine.name,out)
            os.replace(p,quarantine);sync_directory(p.parent)
        c.event("FILE_T003","Mutation completed",visibility=audit)
        return self.done(actor,op,out)

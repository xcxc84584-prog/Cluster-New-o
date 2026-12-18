"""Persistent per-account identities; visitor identity is never a credential."""
import re, secrets, time, uuid, hashlib
from ....contracts import fail
from ....audit import Chain
from ...P03_Mount.Task import workspaces
from . import agents
from .credentials import token, token_hash, password_hash, verify

TTL=7*86400
SESSION_TTL=30*86400
class Accounts:
    def __init__(self,db,clock=time.time):
        self.db=db; self.clock=clock
        db.executescript("""
        CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,name TEXT UNIQUE COLLATE NOCASE,kind TEXT,salt TEXT,digest TEXT,guest_hash TEXT UNIQUE,last_login REAL,expired INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS login_throttle(identity TEXT PRIMARY KEY,window_start REAL NOT NULL,failures INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS account_sessions(hash TEXT PRIMARY KEY,account_id TEXT,expires REAL);
        CREATE INDEX IF NOT EXISTS account_sessions_account ON account_sessions(account_id);
        CREATE INDEX IF NOT EXISTS account_sessions_expiry ON account_sessions(expires);
        CREATE INDEX IF NOT EXISTS visitor_expiry ON accounts(last_login) WHERE kind='visitor' AND expired=0;
        """)
        workspaces.initialize(db)
        agents.initialize(db)
        self.expire()
    def expire(self):
        now=self.clock()
        rows=self.db.execute("SELECT id FROM accounts WHERE kind='visitor' AND expired=0 AND last_login<=?",(now-TTL,)).fetchall()
        for (aid,) in rows:
            c=Chain(self.db,aid,uuid.uuid4().hex,"AUTH_EXPIRY")
            c.event("ST_AUTH_EXPIRE","Visitor expired; identity released; audit retained",visibility=3,kind="CHAIN_START")
            with self.db:
                self.db.execute("UPDATE accounts SET expired=1,guest_hash=NULL WHERE id=?",(aid,))
                self.db.execute("DELETE FROM account_sessions WHERE account_id=?",(aid,))
                workspaces.release(self.db,aid)
                self.db.execute("UPDATE agent_tokens SET revoked=1 WHERE account_id=?",(aid,))
                self.db.execute("UPDATE approvals SET status='DENIED' WHERE actor IN (SELECT id FROM agent_tokens WHERE account_id=?) AND status IN ('PENDING','APPROVED')",(aid,))
            c.end(visibility=3)
        with self.db:
            self.db.execute("DELETE FROM account_sessions WHERE expires<=?",(now,))
            self.db.execute("DELETE FROM login_throttle WHERE window_start<=?",(now-300,))
    def info(self,aid):
        row=self.db.execute("SELECT id,name,kind,last_login FROM accounts WHERE id=? AND expired=0",(aid,)).fetchone()
        return dict(zip(("id","name","kind","last_login"),row)) if row else None
    def session(self,raw):
        self.expire()
        if not raw or len(raw)>128:return None
        row=self.db.execute("SELECT account_id FROM account_sessions WHERE hash=? AND expires>?",(token_hash(raw),self.clock())).fetchone()
        account=self.info(row[0]) if row else None
        # A browser actively resuming its visitor session renews the idle lifetime.
        if account and account["kind"]=="visitor" and self.clock()-account["last_login"]>=3600:
            with self.db:self.db.execute("UPDATE accounts SET last_login=? WHERE id=?",(self.clock(),account["id"]))
            account=self.info(account["id"])
        return account
    def guest_info(self,raw):
        self.expire()
        if not raw or len(raw)>128:return None
        row=self.db.execute("SELECT id FROM accounts WHERE guest_hash=? AND expired=0",(token_hash(raw),)).fetchone()
        return self.info(row[0]) if row else None
    def enter(self,action,data,guest_cookie=None,old_session=None):
        self.expire(); now=self.clock(); guest_secret=None
        if action in ("register","login"):
            name=data.get("account"); password=data.get("password")
            if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}",name) or name.lower() in ("owner","admin","agent","visitor"):
                fail("ACCOUNT_INVALID","Account must contain 3–40 letters, digits, dots, underscores or hyphens.",field="account")
            if not isinstance(password,str) or not 8<=len(password)<=128:
                fail("PASSWORD_INVALID","Password must contain 8–128 characters.",field="password")
            if action=="register":
                if data.get("confirmation")!=password:fail("PASSWORD_MISMATCH","Passwords differ.",field="confirmation")
                if self.db.execute("SELECT 1 FROM accounts WHERE name=?",(name,)).fetchone():fail("ACCOUNT_EXISTS","Account already exists.",field="account")
                aid="account:"+uuid.uuid4().hex; salt=secrets.token_hex(16)
                with self.db:self.db.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?,?,0)",(aid,name,"user",salt,password_hash(password,salt),None,now))
            else:
                key=hashlib.sha256(name.lower().encode()).hexdigest()
                for identity,maximum in ((key,8),("global",60)):
                    throttle=self.db.execute("SELECT failures FROM login_throttle WHERE identity=?",(identity,)).fetchone()
                    if throttle and throttle[0]>=maximum:fail("LOGIN_RATE_LIMIT","Too many failed sign-in attempts. Try again later.",retry_after_seconds=300)
                row=self.db.execute("SELECT id,salt,digest FROM accounts WHERE name=? AND kind='user' AND expired=0",(name,)).fetchone()
                valid=verify(password,row[1] if row else "0"*32,row[2] if row else "0"*128)
                if not row or not valid:
                    with self.db:
                        for identity in (key,"global"):
                            self.db.execute("INSERT INTO login_throttle VALUES(?,?,1) ON CONFLICT(identity) DO UPDATE SET failures=failures+1",(identity,now))
                    fail("LOGIN_FAILED","Account or password is incorrect.")
                with self.db:self.db.execute("DELETE FROM login_throttle WHERE identity=?",(key,))
                aid=row[0]
        elif action=="guest":
            existing=self.guest_info(guest_cookie)
            if existing:aid=existing["id"];guest_secret=guest_cookie
            else:
                uid=uuid.uuid4().hex; aid="visitor:"+uid;guest_secret=token()
                with self.db:self.db.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?,?,0)",(aid,"visitor("+uid+")","visitor",None,None,token_hash(guest_secret),now))
        else:fail("INVALID_ARGUMENT","Unsupported account action")
        raw=token()
        with self.db:
            self.db.execute("UPDATE accounts SET last_login=? WHERE id=?",(now,aid))
            if old_session:self.db.execute("DELETE FROM account_sessions WHERE hash=?",(token_hash(old_session),))
            self.db.execute("INSERT INTO account_sessions VALUES(?,?,?)",(token_hash(raw),aid,now+SESSION_TTL))
        return self.info(aid),raw,guest_secret
    def logout(self,raw):
        if raw:
            with self.db:self.db.execute("DELETE FROM account_sessions WHERE hash=?",(token_hash(raw),))

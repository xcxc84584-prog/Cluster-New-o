"""Scoped agent credentials. Browser session can issue/revoke; bearer cannot administer."""
import time,uuid
from ....audit import Chain
from ....contracts import fail
from ...P03_Mount.Task import workspaces
from .credentials import token,token_hash
TTL=86400

def initialize(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS agent_tokens(id TEXT PRIMARY KEY,account_id TEXT NOT NULL,hash TEXT UNIQUE NOT NULL,created REAL NOT NULL,expires REAL NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX IF NOT EXISTS agent_tokens_account ON agent_tokens(account_id,expires);
    CREATE TABLE IF NOT EXISTS agent_devices(id TEXT PRIMARY KEY,account_id TEXT NOT NULL,agent_id TEXT NOT NULL UNIQUE,created REAL NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,FOREIGN KEY(agent_id) REFERENCES agent_tokens(id));
    CREATE INDEX IF NOT EXISTS agent_devices_account ON agent_devices(account_id,revoked);
    CREATE TABLE IF NOT EXISTS approval_context(id TEXT PRIMARY KEY,account_id TEXT NOT NULL,target TEXT NOT NULL,right_code TEXT NOT NULL);
    """)
    # Upgrade active credentials from installations predating the device table.
    with db:
        db.execute("""INSERT INTO agent_devices(id,account_id,agent_id,created,revoked)
          SELECT 'device:'||substr(t.id,7),t.account_id,t.id,t.created,t.revoked
          FROM agent_tokens t WHERE NOT EXISTS
          (SELECT 1 FROM agent_devices d WHERE d.agent_id=t.id)""")
def audit(db,aid,msg):
    c=Chain(db,aid,uuid.uuid4().hex,"ACCOUNT_AGENT");c.event("ST_AGENT",msg,visibility=3,kind="CHAIN_START");c.end(visibility=3)
def issue(db,aid):
    raw="ca_"+token(); ident="agent:"+uuid.uuid4().hex; now=time.time()
    with db:
        db.execute("INSERT INTO agent_tokens VALUES(?,?,?,?,?,0)",(ident,aid,token_hash(raw),now,now+TTL))
        db.execute("INSERT INTO agent_devices VALUES(?,?,?,?,0)",("device:"+uuid.uuid4().hex,aid,ident,now))
    audit(db,aid,"Scoped agent credential issued")
    return {"id":ident,"token":raw,"expires":now+TTL}
def authenticate(db,raw):
    if not isinstance(raw,str) or not raw.startswith("ca_") or len(raw)>128:return None
    return db.execute("SELECT t.id,t.account_id FROM agent_tokens t JOIN accounts a ON a.id=t.account_id JOIN agent_devices d ON d.agent_id=t.id AND d.account_id=t.account_id WHERE t.hash=? AND t.revoked=0 AND d.revoked=0 AND t.expires>? AND a.expired=0",(token_hash(raw),time.time())).fetchone()
def listing(db,aid):
    return [dict(zip(("id","created","expires","revoked"),x)) for x in db.execute("SELECT id,created,expires,revoked FROM agent_tokens WHERE account_id=? ORDER BY created DESC LIMIT 100",(aid,))]
def revoke(db,aid,ident):
    if not isinstance(ident,str):fail("INVALID_ARGUMENT","Agent ID required.")
    with db:
        row=db.execute("UPDATE agent_tokens SET revoked=1 WHERE id=? AND account_id=? AND revoked=0",(ident,aid))
        if not row.rowcount:fail("RESOURCE_NOT_FOUND","Agent credential unavailable.")
        db.execute("UPDATE agent_devices SET revoked=1 WHERE agent_id=? AND account_id=?",(ident,aid))
        db.execute("UPDATE approvals SET status='DENIED' WHERE actor=? AND status IN ('PENDING','APPROVED')",(ident,))
    audit(db,aid,"Scoped agent credential revoked")
def approvals(db,aid):
    return [dict(zip(("id","agent_id","operation_id","target","right","expires","request_hash"),x)) for x in db.execute("SELECT a.id,a.actor,a.op,c.target,c.right_code,a.expires,a.hash FROM approvals a JOIN approval_context c ON c.id=a.id JOIN agent_tokens t ON t.id=a.actor WHERE c.account_id=? AND t.account_id=? AND t.revoked=0 AND EXISTS (SELECT 1 FROM agent_devices d WHERE d.agent_id=t.id AND d.account_id=t.account_id AND d.revoked=0) AND t.expires>? AND a.status='PENDING' AND a.expires>? AND a.version=? ORDER BY a.expires LIMIT 100",(aid,aid,time.time(),time.time(),workspaces.version(db,aid)))]
def decide(db,aid,ident,approve):
    if not isinstance(ident,str) or type(approve) is not bool:fail("INVALID_ARGUMENT","Approval ID and explicit boolean required.")
    with db:
        cur=db.execute("UPDATE approvals SET status=? WHERE id=? AND status='PENDING' AND expires>? AND version=? AND id IN (SELECT c.id FROM approval_context c WHERE c.account_id=?) AND actor IN (SELECT t.id FROM agent_tokens t JOIN agent_devices d ON d.agent_id=t.id AND d.account_id=t.account_id WHERE t.account_id=? AND t.revoked=0 AND d.revoked=0 AND t.expires>?)",("APPROVED" if approve else "DENIED",ident,time.time(),workspaces.version(db,aid),aid,aid,time.time()))
        if cur.rowcount!=1:fail("RESOURCE_NOT_FOUND","Pending account approval unavailable.")
    audit(db,aid,"Scoped agent approval decision recorded")
    return {"approval_id":ident,"approved":approve}


def list_devices(db, aid):
    """List the signed-in account's device identities, never their credentials."""
    rows = db.execute(
        """SELECT d.id,d.agent_id,d.created,t.expires,(d.revoked OR t.revoked)
           FROM agent_devices d JOIN agent_tokens t
             ON t.id=d.agent_id AND t.account_id=d.account_id
           WHERE d.account_id=? ORDER BY d.created DESC,d.id LIMIT 100""", (aid,))
    return [dict(zip(("id", "agent_id", "created", "expires", "revoked"), row)) for row in rows]


def revoke_device(db, aid, device_id):
    """Revoke a paired identity and cancel its pending grants atomically."""
    if not isinstance(device_id, str) or len(device_id) > 80:
        fail("INVALID_ARGUMENT", "Device ID required.")
    with db:
        row = db.execute(
            "SELECT agent_id FROM agent_devices WHERE id=? AND account_id=? AND revoked=0",
            (device_id, aid)).fetchone()
        if not row:
            fail("RESOURCE_NOT_FOUND", "Account device unavailable.")
        db.execute("UPDATE agent_devices SET revoked=1 WHERE id=? AND account_id=?", (device_id, aid))
        db.execute("UPDATE approvals SET status='DENIED' WHERE actor=? AND status IN ('PENDING','APPROVED')",
                   (row[0],))
    audit(db, aid, "Paired local device revoked")
    return {"revoked": True}

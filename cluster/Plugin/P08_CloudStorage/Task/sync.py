"""Explicit outbound synchronization: immutable audit events + per-device metadata.
No credentials, raw paths, session digests, or local-only logs leave SQLite.
"""
import hashlib,hmac,json,os,sqlite3,time,uuid,secrets,argparse,sys,random
from ....MainCore.lock import StateLock
from pathlib import Path
from urllib.parse import urlsplit,parse_qs
from ...P07_UnifiedLog.Task.storage import canonical
BATCH=100

def connection_url():
    dsn=os.environ.get("CLUSTER_NEON_DATABASE_URL","")
    u=urlsplit(dsn)
    if u.scheme not in ("postgresql","postgres") or not u.hostname or not u.hostname.endswith(".neon.tech") or parse_qs(u.query).get("sslmode")!=["verify-full"]:
        raise ValueError("A Neon TLS verify-full URL is required.")
    return dsn

def initialize(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS cloud_sync_status(singleton INTEGER PRIMARY KEY CHECK(singleton=1),last_success REAL,last_failure REAL,consecutive_failures INTEGER NOT NULL DEFAULT 0,next_retry REAL);
    INSERT OR IGNORE INTO cloud_sync_status(singleton) VALUES(1);
    CREATE TABLE IF NOT EXISTS cloud_device(id TEXT PRIMARY KEY, secret TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS cloud_audit_ack(event_id TEXT PRIMARY KEY, acknowledged_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS cloud_device_state(account_id TEXT PRIMARY KEY,revision INTEGER NOT NULL,content_hash TEXT NOT NULL,body TEXT NOT NULL,acked INTEGER NOT NULL DEFAULT 0);
    """)
    with db:
        db.execute("INSERT INTO cloud_device SELECT ?,? WHERE NOT EXISTS(SELECT 1 FROM cloud_device)",(str(uuid.uuid4()),secrets.token_hex(32)))
    return db.execute("SELECT id,secret FROM cloud_device").fetchone()
def capture(db,secret):
    # Lock briefly so the account, grants and policies are one coherent snapshot.
    db.execute("BEGIN IMMEDIATE")
    try:
        for aid,name,kind,last,expired in db.execute("SELECT id,name,kind,last_login,expired FROM accounts"):
            mounts=[a for (a,) in db.execute("SELECT alias FROM account_mounts WHERE account_id=? ORDER BY alias",(aid,))]
            policies=[{"alias":a,"resource_ref":hmac.new(bytes.fromhex(secret),(aid+"\0"+a+"\0"+k).encode(),hashlib.sha256).hexdigest(),"mask":m} for a,k,m in db.execute("SELECT alias,key,mask FROM account_policies WHERE account_id=? ORDER BY alias,key",(aid,))]
            ver=db.execute("SELECT version FROM account_policy_versions WHERE account_id=?",(aid,)).fetchone()
            body=canonical({"account_id":aid,"display_name":name,"kind":kind,"last_login":last,"expired":bool(expired),"mounts":mounts,"policies":policies,"policy_version":ver[0] if ver else 1})
            digest=hashlib.sha256(body.encode()).hexdigest()
            db.execute("INSERT INTO cloud_device_state VALUES(?,1,?,?,0) ON CONFLICT(account_id) DO UPDATE SET revision=revision+1,content_hash=excluded.content_hash,body=excluded.body,acked=0 WHERE cloud_device_state.content_hash!=excluded.content_hash",(aid,digest,body))
        db.commit()
    except BaseException:db.rollback();raise
def pending_audit(db):
    return db.execute("SELECT o.id,o.run,o.actor,o.visibility,o.stamp,t.hash,t.body,o.occurrence FROM log_occurrences o JOIN log_templates t ON t.hash=o.template LEFT JOIN cloud_audit_ack a ON a.event_id=o.id WHERE o.visibility & 2 != 0 AND a.event_id IS NULL ORDER BY o.seq LIMIT ?",(BATCH,)).fetchall()
def pending_state(db):
    return db.execute("SELECT account_id,revision,content_hash,body FROM cloud_device_state WHERE acked=0 ORDER BY account_id LIMIT ?",(BATCH,)).fetchall()
class Postgres:
    def __init__(self,conn):self.conn=conn
    def apply(self,device,events,states):
        # ACK is returned only after PostgreSQL transaction commits. Validate
        # duplicate keys against the exact content (never overwrite immutable logs).
        with self.conn.transaction():
            if events:
                payload=json.dumps([dict(event_id=e[0],chain_run_id=e[1],actor_id=e[2],visibility=e[3],event_at=e[4],template_hash=e[5],template=json.loads(e[6]),occurrence=json.loads(e[7])) for e in events])
                src="jsonb_to_recordset(%s::jsonb) AS s(event_id text,chain_run_id text,actor_id text,visibility smallint,event_at timestamptz,template_hash text,template jsonb,occurrence jsonb)"
                self.conn.execute("INSERT INTO cluster_new.log_templates SELECT DISTINCT template_hash,template FROM "+src+" WHERE true ON CONFLICT DO NOTHING",(payload,))
                self.conn.execute("INSERT INTO cluster_new.admin_log_events(event_id,chain_run_id,actor_id,visibility,event_at,template_hash,occurrence) SELECT event_id,chain_run_id,actor_id,visibility,event_at,template_hash,occurrence FROM "+src+" WHERE true ON CONFLICT(event_id) DO NOTHING",(payload,))
                check=self.conn.execute("SELECT count(*) FROM "+src+" JOIN cluster_new.log_templates t ON t.template_hash=s.template_hash AND t.body=s.template JOIN cluster_new.admin_log_events e ON e.event_id=s.event_id AND e.chain_run_id=s.chain_run_id AND e.actor_id=s.actor_id AND e.visibility=s.visibility AND e.event_at=s.event_at AND e.template_hash=s.template_hash AND e.occurrence=s.occurrence",(payload,)).fetchone()
                if check!=(len(events),):raise ValueError("Event or template collision")
                self.conn.execute("INSERT INTO cluster_new.audit_receipts(device_id,event_id) SELECT %s::uuid,event_id FROM "+src+" WHERE true ON CONFLICT DO NOTHING",(device,payload))
            if states:
                payload=json.dumps([dict(account_id=s[0],revision=s[1],content_hash=s[2],body=json.loads(s[3])) for s in states])
                src="jsonb_to_recordset(%s::jsonb) AS s(account_id text,revision bigint,content_hash text,body jsonb)"
                self.conn.execute("INSERT INTO cluster_new.device_state(device_id,account_id,revision,content_hash,body) SELECT %s::uuid,account_id,revision,content_hash,body FROM "+src+" WHERE true ON CONFLICT(device_id,account_id) DO UPDATE SET revision=excluded.revision,content_hash=excluded.content_hash,body=excluded.body,updated_at=now() WHERE device_state.revision<excluded.revision",(device,payload))
                check=self.conn.execute("SELECT count(*) FROM "+src+" JOIN cluster_new.device_state d ON d.device_id=%s::uuid AND d.account_id=s.account_id AND d.revision=s.revision AND d.content_hash=s.content_hash AND d.body=s.body",(payload,device)).fetchone()
                if check!=(len(states),):raise ValueError("State conflict; do not overwrite newer device state")
def sync_once(db,remote,max_batches=10):
    device,secret=initialize(db);capture(db,secret);total_events=total_states=0
    for _ in range(max_batches):
        events=pending_audit(db);states=pending_state(db)
        if not events and not states:break
        remote.apply(device,events,states)
        # Lost ACK or crash before this commit means a safe idempotent resend.
        with db:
            db.executemany("INSERT OR IGNORE INTO cloud_audit_ack VALUES(?,?)",[(e[0],time.time()) for e in events])
            db.executemany("UPDATE cloud_device_state SET acked=1 WHERE account_id=? AND revision=? AND content_hash=?",[(s[0],s[1],s[2]) for s in states])
        total_events+=len(events);total_states+=len(states)
    return {"audit_acked":total_events,"states_acked":total_states,"more":bool(pending_audit(db) or pending_state(db))}
def sync_status(db,success,interval):
    with db:
        if success:
            db.execute("UPDATE cloud_sync_status SET last_success=?,consecutive_failures=0,next_retry=NULL WHERE singleton=1",(time.time(),))
            return interval
        n=db.execute("SELECT consecutive_failures FROM cloud_sync_status WHERE singleton=1").fetchone()[0]+1
        delay=max(5,min(900,interval*2**min(n-1,8))*random.uniform(.8,1.0))
        db.execute("UPDATE cloud_sync_status SET last_failure=?,consecutive_failures=?,next_retry=? WHERE singleton=1",(time.time(),n,time.time()+delay))
        return delay

def main():
    p=argparse.ArgumentParser(description="Explicitly send admin audit and account metadata to configured Neon.")
    p.add_argument("--state",default=str(Path.home()/".cluster-new"));p.add_argument("--watch",action="store_true");p.add_argument("--interval",type=int,default=30)
    a=p.parse_args()
    if a.interval<5:p.error("interval >= 5 seconds")
    try:
        import psycopg
        dsn=connection_url()
        path=Path(a.state).resolve()/"cluster.sqlite3"
        if not path.is_file():raise ValueError("Local service state unavailable")
        lock=StateLock(path.parent,"sync.lock");lock.acquire()
        try:
            db=sqlite3.connect(path,timeout=10)
            try:
                initialize(db)
                while True:
                    if a.watch:
                        retry=db.execute("SELECT next_retry FROM cloud_sync_status WHERE singleton=1").fetchone()[0]
                        if retry:time.sleep(min(900,max(0,retry-time.time())))
                    try:
                        with psycopg.connect(dsn,autocommit=True,connect_timeout=10) as conn:
                            print(json.dumps(sync_once(db,Postgres(conn))),flush=True)
                        delay=sync_status(db,True,a.interval)
                    except Exception:
                        delay=sync_status(db,False,a.interval)
                        print("Cloud sync failed; local data and unacknowledged batches retained.",file=sys.stderr,flush=True)
                        if not a.watch:return 1
                        continue
                    if not a.watch:return 0
                    time.sleep(delay)
            finally:db.close()
        finally:lock.close()
    except KeyboardInterrupt:return 0
    except Exception:
        print("Cloud sync unavailable; configure PostgreSQL dependency and TLS connection locally.",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())

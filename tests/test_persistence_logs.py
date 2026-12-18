import tempfile,unittest,json,sqlite3,uuid
from pathlib import Path
from cluster.core import Core
from cluster.Plugin.P06_SessionTask.Task.accounts import Accounts,TTL
from cluster.Plugin.P03_Mount.Task import workspaces
from cluster.Plugin.P07_UnifiedLog.Task.storage import query,initialize
from cluster.audit import Chain

class PersistenceTests(unittest.TestCase):
    def test_account_mount_policy_restart_and_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"mounted";root.mkdir();(root/"file.txt").write_text("x")
            state=Path(d)/"state";core=Core(state);now=[1000000]
            users=Accounts(core.db,lambda:now[0])
            a,session,_=users.enter("register",{"account":"alice","password":"password123","confirmation":"password123"})
            b,_,guest=users.enter("guest",{})
            a,b=a["id"],b["id"]
            def cmd(root,father,child,**options):return {"root":root,"father":father,"child":child,"options":options}
            self.assertEqual(core.execute("owner",cmd("write","mount","data",path=str(root)))["status"],"OK")
            for ident in (a,b):
                self.assertEqual(core.execute("owner",cmd("write","mount","data",account=ident))["status"],"OK")
            self.assertEqual(workspaces.command(core.db,a,cmd("write","permission","data:/",mask=8,expected_version=2))["policy_version"],3)
            self.assertEqual(workspaces.command(core.db,b,cmd("read","permission","data:/"))["mask"],0)
            core.db.close();core=Core(state);users=Accounts(core.db,lambda:now[0])
            self.assertEqual(users.session(session)["id"],a)
            self.assertEqual(workspaces.command(core.db,a,cmd("read","mount","ALL")),[{"alias":"data","path":"data:/"}])
            self.assertEqual(workspaces.command(core.db,a,cmd("read","permission","data:/file.txt"))["mask"],8)
            now[0]+=TTL;users.expire()
            self.assertIsNone(users.guest_info(guest))
            self.assertEqual(core.db.execute("SELECT count(*) FROM account_mounts WHERE account_id=?",(b,)).fetchone()[0],0)
            self.assertEqual(core.execute("owner",cmd("delete","mount","data",confirm=True))["status"],"OK")
            self.assertEqual(workspaces.command(core.db,a,cmd("read","mount","ALL")),[])
            core.db.close()
    def test_dictionary_pagination_migration(self):
        with tempfile.TemporaryDirectory() as d:
            core=Core(d);db=core.db
            c=Chain(db,"account:a","op")
            hidden=c.event("TEST","Private administrator step",visibility=2)
            for _ in range(60):c.event("TEST","Repeated wording",visibility=3)
            self.assertEqual(db.execute("SELECT count(*) FROM log_templates").fetchone()[0],2)
            self.assertEqual(db.execute("SELECT count(*) FROM log_occurrences").fetchone()[0],61)
            cursor=None;ids=[];events=[]
            while True:
                page=query(db,actor="account:a",before=cursor,limit=7,filters=[{"type":"ALL","q":"Repeated wording"}])
                events.extend(page["events"]);ids.extend(e["event_id"] for e in page["events"]);cursor=page["next_cursor"]
                if cursor is None:break
            self.assertEqual(len(set(ids)),60)
            self.assertNotIn(hidden["event_id"],[e["parent_span_id"] for e in events])
            self.assertTrue(any(e["parent_span_id"] for e in events))
            self.assertEqual(query(db,actor="account:b")["events"],[])
            # Reconstruct a v0.1.1 database with duplicated legacy projections.
            old=sqlite3.connect(":memory:")
            for table in ("local_events","admin_events"):
                old.execute(f"CREATE TABLE {table}(id TEXT PRIMARY KEY,run TEXT,body TEXT)")
                old.executemany(f"INSERT INTO {table} VALUES(?,?,?)",db.execute(f"SELECT id,run,body FROM {table}").fetchall())
            old.commit();initialize(old);initialize(old)
            self.assertEqual(old.execute("SELECT count(*) FROM log_occurrences").fetchone()[0],61)
            self.assertEqual(old.execute("SELECT count(*) FROM local_events").fetchone()[0],60)
            self.assertEqual([json.loads(r[0]) for r in old.execute("SELECT body FROM log_events ORDER BY seq")],[json.loads(r[0]) for r in db.execute("SELECT body FROM log_events ORDER BY seq")])
            old.close();db.close()

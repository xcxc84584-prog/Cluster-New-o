import tempfile,unittest,hashlib
from pathlib import Path
from cluster.core import Core
from cluster.audit import Chain
from cluster.MainCore.lock import StateLock
from cluster.Plugin.P07_UnifiedLog.Task.storage import verify_page
from cluster.Plugin.P08_CloudStorage.Task.sync import initialize,sync_status
from cluster.Plugin.P03_Mount.Task.paths import split_virtual
from cluster.contracts import ClusterError
def cmd(r,f,t,**options):return {"root":r,"father":f,"child":t,"options":options}
class HardeningTests(unittest.TestCase):
    def test_lock(self):
        with tempfile.TemporaryDirectory() as d:
            a=StateLock(d);b=StateLock(d)
            a.acquire()
            try:
                with self.assertRaises(OSError):b.acquire()
            finally:a.close()
            b.acquire();b.close()
    def test_windows_aliases(self):
        for name in ("a\n.txt","FILE~1.txt","CON .txt","COM¹.txt","CONOUT$"):
            with self.assertRaises(ClusterError):split_virtual("work:/"+name)
    def test_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            core=Core(d);db=core.db
            c=Chain(db,"account:a","op")
            c.event("TEST","private",visibility=1)
            e=c.event("TEST","shared",visibility=3)
            c.end(visibility=2)
            p=verify_page(db,limit=1)
            self.assertEqual(p["checked"],1);self.assertTrue(p["valid"])
            self.assertTrue(verify_page(db,after=p["next_cursor"],through=p["through"])["valid"])
            with db:db.execute("UPDATE log_integrity SET digest='bad' WHERE id=?",(e["event_id"],))
            p=verify_page(db);self.assertFalse(p["valid"]);self.assertEqual(p["issues"][0]["event_id"],e["event_id"])
            db.close()
    def test_recover_proven_commit(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);root=base/"work";root.mkdir();state=base/"state";p=root/"a.txt";p.write_bytes(b"new")
            core=Core(state);core.execute("owner",cmd("write","mount","work",path=str(root)))
            v=hashlib.sha256(b"new").hexdigest()
            with core.db:core.db.execute("INSERT INTO operations VALUES('agent','op','hash','COMMITTING','null')")
            core.record_mutation("agent","op","work:/a.txt","replace",v,p.stat(),".cluster-stage",{"version":v,"bytes":3})
            core.db.close();core=Core(state)
            self.assertEqual(core.db.execute("SELECT status FROM operations WHERE id='op'").fetchone()[0],"DONE")
            core.db.close()
    def test_retry_state(self):
        with tempfile.TemporaryDirectory() as d:
            core=Core(d);initialize(core.db)
            a=sync_status(core.db,False,30);b=sync_status(core.db,False,30)
            self.assertGreater(b,a)
            self.assertEqual(core.db.execute("SELECT consecutive_failures FROM cloud_sync_status").fetchone()[0],2)
            sync_status(core.db,True,30)
            self.assertEqual(core.db.execute("SELECT consecutive_failures,next_retry FROM cloud_sync_status").fetchone(),(0,None))
            core.db.close()
    def test_cloud_query_adapter(self):
        from cluster.Linker.L05_Log.cloud import page
        class Conn:
            def execute(self,sql,params=()):
                if "max(sequence)" in sql:return self
                if "event_id=ANY" in sql:return []
                self.params=params
                return self
            def fetchone(self):return (9,)
            def fetchall(self):return [(9,{"visibility_mask":3},{"event_id":"x","parent_span_id":"hidden"}),(8,{"visibility_mask":2},{"event_id":"y"})]
        c=Conn();p=page(c,{"limit":1,"actor":"account:a"})
        self.assertEqual(c.params,(9,"account:a",2))
        self.assertEqual(p["next_cursor"],9)
        self.assertIsNone(p["events"][0]["parent_span_id"])
        with self.assertRaises(ClusterError):page(c,{"limit":501})
    def test_login_throttle_survives_restart(self):
        from cluster.Plugin.P06_SessionTask.Task.accounts import Accounts
        with tempfile.TemporaryDirectory() as d:
            now=[1000000];core=Core(d);a=Accounts(core.db,lambda:now[0])
            a.enter("register",{"account":"alice","password":"correct-password","confirmation":"correct-password"})
            for _ in range(8):
                with self.assertRaises(ClusterError) as e:a.enter("login",{"account":"alice","password":"wrong-password"})
                self.assertEqual(e.exception.code,"LOGIN_FAILED")
            core.db.close();core=Core(d);a=Accounts(core.db,lambda:now[0])
            with self.assertRaises(ClusterError) as e:a.enter("login",{"account":"alice","password":"correct-password"})
            self.assertEqual(e.exception.code,"LOGIN_RATE_LIMIT")
            now[0]+=301
            self.assertIsNotNone(a.enter("login",{"account":"alice","password":"correct-password"}))
            core.db.close()

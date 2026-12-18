import tempfile,unittest,time,json
from pathlib import Path
from cluster.core import Core
from cluster.Plugin.P06_SessionTask.Task.accounts import Accounts
from cluster.Plugin.P06_SessionTask.Task import agents
from cluster.Plugin.P03_Mount.Task import workspaces
from cluster.Plugin.P08_CloudStorage.Task.sync import sync_once
from cluster.Plugin.P07_UnifiedLog.Task.storage import query
from cluster.audit import Chain
from cluster.contracts import ClusterError

def cmd(r,f,t,op=None,**opts):return {"root":r,"father":f,"child":t,"operation_id":op,"options":opts}
class TestAgentSync(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.core=Core(self.root/"state")
        self.db=self.core.db;self.accounts=Accounts(self.db)
        self.a=self.accounts.enter("register",{"account":"alice","password":"password123","confirmation":"password123"})[0]["id"]
        self.b=self.accounts.enter("guest",{})[0]["id"]
        for alias in ("one","two"):
            p=self.root/alias;p.mkdir();(p/"file.txt").write_text("real content")
            self.core.execute("owner",cmd("write","mount",alias,path=str(p)))
        self.core.execute("owner",cmd("write","mount","one",account=self.a))
        self.core.execute("owner",cmd("write","mount","two",account=self.b))
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def test_agent_scope_approval_and_revocation(self):
        a=agents.issue(self.db,self.a);b=agents.issue(self.db,self.b)
        self.assertEqual(agents.authenticate(self.db,a["token"]),(a["id"],self.a))
        def call(r,f,t,op=None,**o):return self.core.execute(a["id"],cmd(r,f,t,op,**o),scope=self.a)
        self.assertEqual(call("read","file","two:/file.txt")["error"]["code"],"RESOURCE_NOT_FOUND")
        self.assertEqual(call("read","file","one:/file.txt")["error"]["code"],"PERMISSION_DENIED")
        workspaces.command(self.db,self.a,cmd("write","permission","one:/",mask=8+64,expected_version=2))
        read=call("read","file","one:/file.txt")["output"]
        write=call("write","file","one:/file.txt","op1",data="YQ==",expected_version=read["version"])
        self.assertEqual(write["error"]["code"],"APPROVAL_REQUIRED")
        aid=write["error"]["approval_id"]
        with self.assertRaises(ClusterError):agents.decide(self.db,self.b,aid,True)
        self.assertEqual(self.core.execute("owner",cmd("write","approval",aid,approve=True))["status"],"ERROR")
        self.assertEqual(call("write","approval",aid,approve=True)["error"]["code"],"ACCESS_DENIED")
        self.assertEqual(agents.approvals(self.db,self.a)[0]["target"],"one:/file.txt")
        agents.decide(self.db,self.a,aid,True)
        self.assertEqual(call("write","file","one:/file.txt","op1",data="YQ==",expected_version=read["version"])["status"],"OK")
        self.assertEqual((self.root/"one"/"file.txt").read_text(),"a")
        self.assertEqual((self.root/"two"/"file.txt").read_text(),"real content")
        self.assertTrue(any(e["session_id"]==a["id"] for e in query(self.db,actor=self.a,limit=100)["events"]))
        agents.revoke(self.db,self.a,a["id"])
        self.assertIsNone(agents.authenticate(self.db,a["token"]))
        self.assertIsNotNone(agents.authenticate(self.db,b["token"]))
    def test_device_records_persist_revoke_and_backfill(self):
        issued=agents.issue(self.db,self.a)
        row=self.db.execute("SELECT id,revoked FROM agent_devices WHERE agent_id=?",(issued["id"],)).fetchone()
        self.assertTrue(row[0].startswith("device:"))
        self.assertEqual(row[1],0)
        self.assertEqual(agents.authenticate(self.db,issued["token"]),(issued["id"],self.a))
        # Device revocation is independently enforced even while token is live.
        with self.db:
            self.db.execute("UPDATE agent_devices SET revoked=1 WHERE agent_id=?",(issued["id"],))
        self.assertIsNone(agents.authenticate(self.db,issued["token"]))
        agents.revoke(self.db,self.a,issued["id"])
        self.assertEqual(self.db.execute("SELECT revoked FROM agent_devices WHERE agent_id=?",(issued["id"],)).fetchone()[0],1)
        # A legacy pre-device token must be migrated, not silently disabled.
        legacy=agents.issue(self.db,self.a)
        with self.db:self.db.execute("DELETE FROM agent_devices WHERE agent_id=?",(legacy["id"],))
        self.assertIsNone(agents.authenticate(self.db,legacy["token"]))
        agents.initialize(self.db)
        self.assertEqual(agents.authenticate(self.db,legacy["token"]),(legacy["id"],self.a))
        self.assertEqual(self.db.execute("SELECT count(*) FROM agent_devices WHERE agent_id=?",(legacy["id"],)).fetchone()[0],1)

    def test_revoked_device_cannot_approve_pending_write(self):
        issued=agents.issue(self.db,self.a)
        workspaces.command(self.db,self.a,cmd("write","permission","one:/",mask=8+64,expected_version=2))
        call=lambda r,f,t,op=None,**o:self.core.execute(issued["id"],cmd(r,f,t,op,**o),scope=self.a)
        read=call("read","file","one:/file.txt")["output"]
        write=call("write","file","one:/file.txt","device-revoke-op",data="YQ==",expected_version=read["version"])
        self.assertEqual(write["error"]["code"],"APPROVAL_REQUIRED")
        approval_id=write["error"]["approval_id"]
        device = agents.list_devices(self.db, self.a)[0]
        self.assertNotIn("token", device)
        self.assertEqual(agents.list_devices(self.db, self.b), [])
        with self.assertRaises(ClusterError):
            agents.revoke_device(self.db, self.b, device["id"])
        self.assertEqual(agents.revoke_device(self.db, self.a, device["id"]), {"revoked": True})
        self.assertEqual(agents.list_devices(self.db, self.a)[0]["revoked"], 1)
        self.assertIsNone(agents.authenticate(self.db,issued["token"]))
        self.assertEqual(call("read","file","one:/file.txt")["error"]["code"], "AUTH_REQUIRED")
        self.assertEqual(self.db.execute("SELECT status FROM approvals WHERE id=?", (approval_id,)).fetchone(), ("DENIED",))
        self.assertFalse(any(x["id"]==approval_id for x in agents.approvals(self.db,self.a)))
        with self.assertRaises(ClusterError):
            agents.decide(self.db,self.a,approval_id,True)
        self.assertEqual((self.root/"one"/"file.txt").read_text(),"real content")

    def test_ack_retry_and_metadata_delta(self):
        c=Chain(self.db,self.a,"test");local=c.event("TEST","Local only",visibility=1);admin=c.event("TEST","Admin audit",visibility=3)
        class Remote:
            def __init__(self):self.events={};self.states={};self.fail=True
            def apply(self,device,events,states):
                for e in events:
                    if e[0] in self.events:assert self.events[e[0]]==e
                    self.events[e[0]]=e
                for s in states:
                    old=self.states.get((device,s[0]))
                    if old and old[1]==s[1]:assert old==s
                    self.states[device,s[0]]=s
                if self.fail:raise ConnectionError("simulated lost ACK after remote commit")
        remote=Remote()
        with self.assertRaises(ConnectionError):sync_once(self.db,remote)
        self.assertEqual(self.db.execute("SELECT count(*) FROM cloud_audit_ack").fetchone()[0],0)
        remote.fail=False;out=sync_once(self.db,remote)
        self.assertGreater(out["audit_acked"],0);self.assertEqual(out["states_acked"],2)
        self.assertIn(admin["event_id"],remote.events);self.assertNotIn(local["event_id"],remote.events)
        self.assertNotIn(str(self.root),json.dumps(remote.events))
        self.assertEqual(sync_once(self.db,remote)["audit_acked"],0)
        self.assertEqual(sync_once(self.db,remote)["states_acked"],0)
        workspaces.command(self.db,self.a,cmd("write","permission","one:/file.txt",mask=8,expected_version=2))
        self.assertEqual(sync_once(self.db,remote)["states_acked"],1)
        self.assertNotIn("file.txt",str(remote.states))
        self.assertNotIn("password123",str(remote.states))
    def test_full_summary_snapshot(self):
        c=Chain(self.db,self.a,"stats")
        for i in range(40):c.event("TEST","aggregated",visibility=3)
        p=query(self.db,actor=self.a,limit=7,stats=True,filters=[{"type":"ALL","q":"aggregated"}])
        self.assertEqual(p["summary"]["total"],40);self.assertEqual(sum(p["summary"]["hours"]),40)
        c.event("TEST","aggregated",visibility=3)
        count=len(p["events"]);cursor=p["next_cursor"]
        while cursor:
            result=query(self.db,actor=self.a,before=cursor,through=p["through"],limit=7,filters=[{"type":"ALL","q":"aggregated"}])
            count+=len(result["events"]);cursor=result["next_cursor"]
        self.assertEqual(count,40)

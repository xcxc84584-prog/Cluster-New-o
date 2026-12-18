import base64,hashlib,json,tempfile,unittest,os,threading,urllib.request,urllib.error
from pathlib import Path
from cluster.core import Core
from cluster.contracts import valid_mask,decision
from cluster.service import Server
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)/"work";self.root.mkdir()
        self.file=self.root/"test.txt";self.file.write_bytes(b"original")
        self.core=Core(Path(self.tmp.name)/"state")
        self.assertEqual(self.call("owner","write","mount","work",{"path":str(self.root)})["status"],"OK")
    def tearDown(self): self.core.db.close();self.tmp.cleanup()
    def call(self,actor,r,f,t,o=None,op=None):
        return self.core.execute(actor,{"root":r,"father":f,"child":t,"options":o or {},"operation_id":op})
    def policy(self,mask,t="work:/",cascade=False):
        return self.call("owner","write","permission",t,{"mask":mask,"expected_version":self.core.version(),"cascade":cascade})
    def err(self,result,code): self.assertEqual(result.get("error",{}).get("code"),code,result)
    def test_masks(self):
        self.assertEqual(sum(valid_mask(m) for m in range(256)),81)
        self.assertEqual(decision(128,"R"),"REQUEST")
        self.assertEqual(decision(8,"R"),"AUTO")
    def test_read_write_and_version(self):
        self.err(self.call("agent","read","file","work:/test.txt"),"PERMISSION_DENIED")
        self.policy(12)
        out=self.call("agent","read","file","work:/test.txt")["output"]
        self.assertEqual(base64.b64decode(out["content_base64"]),b"original")
        opts={"data":"bmV3","expected_version":out["version"]}
        result=self.call("agent","write","file","work:/test.txt",opts,"write1")
        self.assertEqual(result["status"],"OK",result)
        self.assertEqual(self.file.read_bytes(),b"new")
        self.assertEqual(self.call("agent","write","file","work:/test.txt",opts,"write1")["status"],"OK")
        self.err(self.call("agent","write","file","work:/test.txt",opts,"write2"),"VERSION_CONFLICT")
    def test_override_and_cascade(self):
        self.policy(12);self.policy(8,"work:/test.txt")
        self.err(self.call("agent","write","file","work:/test.txt",{"expected_version":"x","data":"YQ=="}),"PERMISSION_DENIED")
        self.policy(12,cascade=True)
        self.assertEqual(self.call("agent","read","permission","work:/test.txt")["output"]["mask"],12)
    def test_approval(self):
        self.policy(8+64)
        opts={"data":"YQ==","expected_version":hashlib.sha256(b"original").hexdigest()}
        a=self.call("agent","write","file","work:/test.txt",opts,"q1")
        self.err(a,"APPROVAL_REQUIRED")
        aid=a["error"]["approval_id"]
        self.err(self.call("agent","write","approval",aid,{"approve":True}),"ACCESS_DENIED")
        self.assertEqual(self.call("owner","write","approval",aid,{"approve":True})["status"],"OK")
        self.assertEqual(self.call("agent","write","file","work:/test.txt",opts,"q1")["status"],"OK")
        self.assertEqual(self.file.read_bytes(),b"a")
    def test_create_delete(self):
        self.policy(13)
        a=self.call("agent","write","file","work:/new.txt",{"create":True,"data":"YWJj"},"c1")
        self.assertEqual(a["status"],"OK",a)
        v=a["output"]["version"]
        b=self.call("agent","delete","file","work:/new.txt",{"confirm":True,"expected_version":v},"d1")
        self.assertEqual(b["status"],"OK",b)
        self.assertFalse((self.root/"new.txt").exists())
        self.assertEqual((self.root/b["output"]["quarantine_id"]).read_bytes(),b"abc")
    def test_path_and_exec(self):
        self.policy(15)
        self.err(self.call("agent","read","file","work:/../secret"),"PATH_OUT_OF_SCOPE")
        self.err(self.call("agent","exec","file","work:/test.txt"),"SANDBOX_UNAVAILABLE")
        try: os.link(self.file,self.root/"hard")
        except OSError: return
        self.err(self.call("agent","read","file","work:/hard"),"PATH_OUT_OF_SCOPE")
    def test_logs(self):
        self.policy(8);self.call("agent","read","file","work:/test.txt")
        self.call("admin","read","log","ALL")
        local=self.call("owner","read","log","ALL")["output"]
        admin=self.call("admin","read","log","ALL")["output"]
        self.assertTrue(local and admin)
        self.assertTrue(all(e["visibility_mask"]&1 for e in local))
        self.assertTrue(all(e["visibility_mask"]&2 for e in admin))
        both=self.core.db.execute("SELECT l.body,a.body FROM local_events l JOIN admin_events a ON l.id=a.id").fetchall()
        self.assertTrue(both);self.assertTrue(all(a==b for a,b in both))
        self.assertNotIn("original",json.dumps(local))
        self.err(self.call("agent","read","log","ALL"),"ACCESS_DENIED")
    def test_cli_guide(self):
        self.err(self.call("agent","read","perm","work:/test.txt"),"CLI_FATHER_UNKNOWN")
    def test_restart_uncertain(self):
        self.core.db.execute("INSERT INTO operations VALUES('agent','uncertain','hash','COMMITTING','null')")
        self.core.db.commit(); self.core.db.close()
        self.core=Core(Path(self.tmp.name)/"state")
        self.assertEqual(self.call("agent","read","task","uncertain")["output"]["state"],"UNKNOWN")
if __name__=="__main__":unittest.main()

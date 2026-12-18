import tempfile, unittest, threading, json, http.client
from cluster.core import Core
from cluster.service import Server
from cluster.audit import projection
from cluster.Plugin.P06_SessionTask.Task.accounts import Accounts, TTL

class AccountTests(unittest.TestCase):
    def test_expiry_reuse_and_no_secret_logs(self):
        with tempfile.TemporaryDirectory() as d:
            core=Core(d); now=[1000000]; store=Accounts(core.db,lambda:now[0])
            guest,session,key=store.enter("guest",{})
            now[0]+=TTL-1
            again,_,key2=store.enter("guest",{},key)
            self.assertEqual(guest["id"],again["id"]);self.assertEqual(key,key2)
            now[0]+=TTL
            store.expire()
            self.assertIsNone(store.guest_info(key));self.assertIsNone(store.session(session))
            self.assertTrue(any("expired" in e["message"] for e in projection(core.db,True)))
            fresh,_,_=store.enter("guest",{},key)
            self.assertNotEqual(guest["id"],fresh["id"])
            core.db.close()
    def test_http_accounts_isolated(self):
        with tempfile.TemporaryDirectory() as d:
            # Server and SQLite are created on the same thread serving requests.
            ready=threading.Event(); info={}
            def run():
                core=Core(d);server=Server(0,core,{"owner":"o"*32,"admin":"a"*32,"agent":"g"*32})
                info["server"]=server;ready.set()
                try:server.serve_forever()
                finally:server.server_close();core.db.close()
            worker=threading.Thread(target=run,daemon=True);worker.start();self.assertTrue(ready.wait(5))
            server=info["server"];port=server.server_port; origin=f"http://127.0.0.1:{port}"
            def req(path,data=None,jar=None,token=None,source=origin):
                c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
                headers={"Content-Type":"application/json","Origin":source}
                if jar:headers["Cookie"]="; ".join(k+"="+v for k,v in jar.items())
                if token:headers["Authorization"]="Bearer "+token
                c.request("GET" if data is None else "POST",path,None if data is None else json.dumps(data),headers)
                r=c.getresponse(); raw=r.read(); status=r.status
                if jar is not None:
                    for k,v in r.getheaders():
                        if k.lower()=="set-cookie":
                            self.assertIn("HttpOnly",v);self.assertIn("SameSite=Strict",v)
                            k,v=v.split(";",1)[0].split("=",1);jar[k]=v
                c.close()
                return status,json.loads(raw) if raw.startswith(b"{") else raw
            try:
                self.assertIn(b"Cluster",req("/")[1]);self.assertEqual(req("/workspace")[0],303)
                a={};b={};password="Test-Secret-123"
                body={"account":"alice","password":password,"confirmation":password}
                status,result=req("/api/v1/auth/register",body,a)
                self.assertEqual(status,200,result);aid=result["output"]["id"]
                self.assertEqual(req("/workspace",jar=a)[0],200)
                self.assertEqual(req("/api/v1/auth/register",body,{})[1]["error"]["code"],"ACCOUNT_EXISTS")
                self.assertEqual(req("/api/v1/auth/login",{"account":"alice","password":"wrong-password"},b)[1]["error"]["code"],"LOGIN_FAILED")
                self.assertEqual(req("/api/v1/auth/login",body,a,source="https://evil.invalid")[0],403)
                self.assertEqual(req("/api/v1/auth/login",body,a)[0],200)
                gid=req("/api/v1/auth/guest",{},b)[1]["output"]["id"]
                self.assertEqual(req("/api/v1/auth/guest",{},b)[1]["output"]["id"],gid)
                for jar,ident in ((a,aid),(b,gid)):
                    events=req("/api/v1/auth/logs",{},jar)[1]["output"]
                    self.assertTrue(events);self.assertTrue(all(e["actor_id"]==ident and e["visibility_mask"]&1 for e in events))
                    self.assertNotIn(password,json.dumps(events))
                cmd={"root":"read","father":"log","child":"ALL"}
                self.assertEqual(req("/api/v1/commands",cmd,a)[0],401)
                self.assertEqual(req("/admin/v1/audit",cmd,a)[0],401)
                admin=req("/admin/v1/audit",cmd,token="a"*32)[1]["output"]
                self.assertTrue(any(e["error_code"]=="LOGIN_FAILED" for e in admin))
                self.assertNotIn(password,json.dumps(admin))
                self.assertFalse(any(e["actor_id"] in (aid,gid) for e in req("/api/v1/commands",cmd,token="o"*32)[1]["output"]))
                issued=req("/api/v1/auth/agent-issue",{},a)[1]["output"]
                scoped=issued["token"]
                self.assertEqual(req("/api/v1/commands",{"root":"read","father":"mount","child":"ALL"},token=scoped)[1]["output"],[])
                self.assertEqual(req("/admin/v1/audit",cmd,token=scoped)[0],401)
                self.assertEqual(req("/api/v1/auth/agent-revoke",{"id":issued["id"]},b)[0],400)
                self.assertEqual(req("/api/v1/auth/agent-revoke",{"id":issued["id"]},a)[0],200)
                self.assertEqual(req("/api/v1/commands",cmd,token=scoped)[0],401)
                self.assertEqual(req("/admin")[0],404)
                self.assertEqual(req("/admin/v1/log-page",{"stats":True},token="a"*32)[0],200)
                for token in ("o"*32,"g"*32):
                    self.assertEqual(req("/admin/v1/log-page",{},token=token)[0],403)
                    self.assertEqual(req("/admin/v1/log-integrity",{},token=token)[0],403)
                self.assertEqual(req("/admin/v1/log-integrity",{},jar=a)[0],401)
                self.assertTrue(req("/admin/v1/log-integrity",{},token="a"*32)[1]["output"]["valid"])
                self.assertEqual(req("/api/v1/auth/logout",{},a)[0],200)
                self.assertEqual(req("/api/v1/auth/logs",{},a)[0],401)
            finally:
                server.shutdown();worker.join(5)

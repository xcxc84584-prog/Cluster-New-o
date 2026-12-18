"""Local trusted-agent development gateway. No remote or arbitrary shell execution."""
import argparse, hmac, json, os, secrets, sys
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from .core import Core
from .contracts import ClusterError
from .Plugin.P06_SessionTask.Task.accounts import Accounts
from .Plugin.P06_SessionTask.Task import agents
from .Linker.L01_UI.accounts import handle, cookie
from .Plugin.P07_UnifiedLog.Task.storage import query
UI=Path(__file__).resolve().parent.parent/"ui"
class Server(HTTPServer):
    def __init__(self,port,core,tokens):
        self.core=core; self.tokens=tokens; self.accounts=Accounts(core.db)
        super().__init__(("127.0.0.1",port),Handler)
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def send(self,status,data,kind="application/json",cookies=()):
        if kind=="application/json": data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status); self.send_header("Content-Type",kind); self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store"); self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; connect-src 'self'")
        for value in cookies: self.send_header("Set-Cookie",value)
        self.end_headers(); self.wfile.write(data)
    def valid_host(self):
        port=self.server.server_port
        return self.headers.get("Host") in (f"127.0.0.1:{port}",f"localhost:{port}")
    def actor(self):
        token=self.headers.get("Authorization","").removeprefix("Bearer ")
        for role,secret in self.server.tokens.items():
            if hmac.compare_digest(token,secret): return role
        return None
    def do_GET(self):
        if not self.valid_host(): self.send(403,{"error":"ACCESS_DENIED"}); return
        if self.path in ("/","/index.html","/owner","/workspace","/admin","/logo-reference.html"):
            if self.path=="/workspace" and not self.server.accounts.session(cookie(self,"cluster_session")):
                self.send_response(303); self.send_header("Location","/"); self.end_headers(); return
            path=UI/("login.html" if self.path in ("/","/index.html") else "index.html" if self.path in ("/owner","/workspace","/admin") else "logo-reference.html")
            self.send(200,path.read_bytes(),"text/html; charset=utf-8"); return
        self.send(404,{"error":"NOT_FOUND"})
    def do_POST(self):
        origin=self.headers.get("Origin")
        if not self.valid_host() or origin not in (None,"http://"+self.headers.get("Host","")):
            self.send(403,{"status":"ERROR","error":{"code":"ACCESS_DENIED"}}); return
        if self.path.startswith("/api/v1/auth/"):
            # Browser cookie actions require same-origin POST, including login.
            if origin!="http://"+self.headers.get("Host",""):
                self.send(403,{"status":"ERROR","error":{"code":"ACCESS_DENIED"}}); return
            try:
                count=int(self.headers.get("Content-Length","0"))
                if not 0<count<=8192: raise ValueError()
                data=json.loads(self.rfile.read(count))
                if not isinstance(data,dict): raise ValueError()
                result,cookies=handle(self,self.path.rsplit("/",1)[-1],data)
                self.send(200 if result["status"]=="OK" else 400,result,cookies=cookies)
            except ClusterError as e:self.send(401 if e.code=="AUTH_REQUIRED" else 400,{"status":"ERROR","error":e.as_dict()})
            except (ValueError,TypeError,UnicodeError):self.send(400,{"status":"ERROR","error":{"code":"INVALID_ARGUMENT"}})
            except Exception:self.send(503,{"status":"ERROR","error":{"code":"AUDIT_UNAVAILABLE"}})
            return
        role=self.actor()
        scope=None
        if not role and self.path=="/api/v1/commands":
            self.server.accounts.expire()
            found=agents.authenticate(self.server.core.db,self.headers.get("Authorization","").removeprefix("Bearer "))
            if found:role,scope=found
        if not role: self.send(401,{"status":"ERROR","error":{"code":"AUTH_REQUIRED"}}); return
        if self.path in ("/api/v1/log-page","/admin/v1/log-page"):
            if role != ("admin" if self.path.startswith("/admin/") else "owner"):
                self.send(403,{"status":"ERROR","error":{"code":"ACCESS_DENIED"}});return
            try:
                n=int(self.headers.get("Content-Length","0"))
                if not 0<n<=8192:raise ValueError()
                data=json.loads(self.rfile.read(n))
                if not isinstance(data,dict):raise ValueError()
                result=query(self.server.core.db,admin=role=="admin",before=data.get("before"),limit=data.get("limit",25),filters=data.get("filters"),run=data.get("run"),through=data.get("through"),stats=data.get("stats",False))
                self.send(200,{"status":"OK","output":result})
            except ClusterError as e:self.send(400,{"status":"ERROR","error":e.as_dict()})
            except (ValueError,TypeError):self.send(400,{"status":"ERROR","error":{"code":"INVALID_ARGUMENT"}})
            return
        if self.path not in ("/api/v1/commands","/admin/v1/audit"):
            self.send(404,{"error":"NOT_FOUND"}); return
        if (self.path=="/admin/v1/audit")!=(role=="admin"):
            self.send(403,{"status":"ERROR","error":{"code":"ACCESS_DENIED"}}); return
        try:
            count=int(self.headers.get("Content-Length","0"))
            if not 0<count<=12*1024*1024: raise ValueError()
            req=json.loads(self.rfile.read(count))
            if not isinstance(req,dict) or any(not isinstance(req.get(k),str) for k in ("root","father","child")): raise ValueError()
            outcome=self.server.core.execute(role,req,scope=scope)
            self.send(200,outcome)
        except ClusterError as e: self.send(400,{"status":"ERROR","error":e.as_dict()})
        except (ValueError,TypeError,UnicodeError): self.send(400,{"status":"ERROR","error":{"code":"INVALID_ARGUMENT","message":"Malformed request","guide":"Use the documented command schema."}})
        except Exception: self.send(503,{"status":"ERROR","error":{"code":"AUDIT_UNAVAILABLE","message":"Internal failure; operation may require reconciliation."}})
def main():
    p=argparse.ArgumentParser(); p.add_argument("--state",default=str(Path.home()/".cluster-new")); p.add_argument("--port",type=int,default=8000); p.add_argument("--trusted-local",action="store_true",required=True)
    args=p.parse_args()
    tokens={r:os.environ.get("CLUSTER_"+r.upper()+"_TOKEN") or secrets.token_urlsafe(32) for r in ("owner","agent","admin")}
    if len(set(tokens.values()))!=3 or any(len(v)<24 for v in tokens.values()): p.error("Role tokens must be unique and at least 24 characters")
    s=Server(args.port,Core(args.state),tokens)
    # Display locally only; do not send this output to AI agents or logs.
    print("Trusted-local development mode; no OS isolation. UI: http://127.0.0.1:"+str(args.port),flush=True)
    for role,token in tokens.items():
        if not os.environ.get("CLUSTER_"+role.upper()+"_TOKEN"): print(role+" token: "+token,flush=True)
    try: s.serve_forever()
    except KeyboardInterrupt: pass
    finally: s.server_close()
if __name__=="__main__": main()

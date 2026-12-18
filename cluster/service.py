"""Local trusted-agent development gateway. No remote or arbitrary shell execution."""
import argparse, hmac, json, os, secrets, sys
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from .core import Core
from .contracts import ClusterError
from .Plugin.P06_SessionTask.Task.accounts import Accounts
from .Plugin.P06_SessionTask.Task import agents
from .Linker.L01_UI.accounts import handle, cookie
from .Plugin.P07_UnifiedLog.Task.storage import query, verify_page
from .MainCore.lock import StateLock
from .Linker.L05_Log.cloud import remote_page
from .audit import Chain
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
        self.send_header("X-Frame-Options","DENY"); self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Permissions-Policy","camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; connect-src 'self'")
        for value in cookies: self.send_header("Set-Cookie",value)
        self.end_headers(); self.wfile.write(data)
    def valid_host(self):
        port=self.server.server_port
        return self.headers.get("Host") in (f"127.0.0.1:{port}",f"localhost:{port}")
    def actor(self):
        auth=self.headers.get("Authorization","")
        if not auth.startswith("Bearer "):return None
        token=auth[7:]
        for role,secret in self.server.tokens.items():
            if hmac.compare_digest(token,secret): return role
        return None
    def do_GET(self):
        if not self.valid_host(): self.send(403,{"error":"ACCESS_DENIED"}); return
        if self.path=="/health":
            self.send(200,{"status":"OK","service":"cluster-new-o-local-gateway","mode":"trusted-local","cloud_auth":False,"local_gateway_exposed":False}); return
        if self.path=="/assets/portal.js":
            self.send(200,(UI.parent/"web"/"portal.js").read_bytes(),"text/javascript; charset=utf-8"); return
        if self.path=="/assets/owner-files.js":
            self.send(200,(UI/"owner-files.js").read_bytes(),"text/javascript; charset=utf-8"); return
        if self.path in ("/","/index.html","/owner","/workspace","/logo-reference.html"):
            if self.path=="/workspace" and not self.server.accounts.session(cookie(self,"cluster_session")):
                self.send_response(303); self.send_header("Location","/"); self.end_headers(); return
            path=UI/("login.html" if self.path in ("/","/index.html") else "index.html" if self.path in ("/owner","/workspace") else "logo-reference.html")
            self.send(200,path.read_bytes(),"text/html; charset=utf-8"); return
        self.send(404,{"error":"NOT_FOUND"})
    def do_POST(self):
        # Consume a bounded request body before early authorization responses.
        # Closing a TCP socket with unread POST data can reset the response on Windows.
        max_body=12*1024*1024 if self.path in ("/api/v1/commands","/admin/v1/audit") else 8192
        try:
            lengths=self.headers.get_all("Content-Length",[])
            if len(lengths)!=1 or self.headers.get("Transfer-Encoding"):raise ValueError()
            count=int(lengths[0])
            if not 0<count<=max_body:raise ValueError()
            self.connection.settimeout(10)
            body=self.rfile.read(count)
            if len(body)!=count:raise ValueError()
        except (ValueError,OSError):
            self.close_connection=True
            self.send(400,{"status":"ERROR","error":{"code":"INVALID_ARGUMENT"}})
            return
        origin=self.headers.get("Origin")
        if not self.valid_host() or origin not in (None,"http://"+self.headers.get("Host","")):
            self.send(403,{"status":"ERROR","error":{"code":"ACCESS_DENIED"}}); return
        if self.path.startswith("/api/v1/auth/"):
            # Browser cookie actions require same-origin POST, including login.
            if origin!="http://"+self.headers.get("Host",""):
                self.send(403,{"status":"ERROR","error":{"code":"ACCESS_DENIED"}}); return
            try:
                data=json.loads(body)
                if not isinstance(data,dict): raise ValueError()
                result,cookies=handle(self,self.path.rsplit("/",1)[-1],data)
                self.send(200 if result["status"]=="OK" else 429 if result.get("error",{}).get("code")=="LOGIN_RATE_LIMIT" else 400,result,cookies=cookies)
            except ClusterError as e:self.send(401 if e.code=="AUTH_REQUIRED" else 400,{"status":"ERROR","error":e.as_dict()})
            except (ValueError,TypeError,UnicodeError):self.send(400,{"status":"ERROR","error":{"code":"INVALID_ARGUMENT"}})
            except Exception:self.send(503,{"status":"ERROR","error":{"code":"AUDIT_UNAVAILABLE"}})
            return
        role=self.actor()
        scope=None
        if not role and self.path=="/api/v1/commands":
            self.server.accounts.expire()
            auth=self.headers.get("Authorization","")
            found=agents.authenticate(self.server.core.db,auth[7:]) if auth.startswith("Bearer ") else None
            if found:role,scope=found
        if not role: self.send(401,{"status":"ERROR","error":{"code":"AUTH_REQUIRED"}}); return
        if self.path in ("/api/v1/log-page","/admin/v1/log-page","/admin/v1/log-integrity","/admin/v1/cloud-log-page"):
            if role != ("admin" if self.path.startswith("/admin/") else "owner"):
                self.send(403,{"status":"ERROR","error":{"code":"ACCESS_DENIED"}});return
            try:
                data=json.loads(body)
                if not isinstance(data,dict):raise ValueError()
                if self.path=="/admin/v1/cloud-log-page":
                    result=remote_page(data)
                elif self.path=="/admin/v1/log-integrity":
                    result=verify_page(self.server.core.db,after=data.get("after",0),limit=data.get("limit",100),through=data.get("through"))
                else:
                    result=query(self.server.core.db,admin=role=="admin",before=data.get("before"),limit=data.get("limit",25),filters=data.get("filters"),run=data.get("run"),through=data.get("through"),stats=data.get("stats",False))
                if role=="admin":
                    c=Chain(self.server.core.db,"admin",secrets.token_hex(16),"AUDIT_QUERY")
                    c.event("LOG_QUERY","Administrator queried audit interface",visibility=2,kind="CHAIN_START")
                    c.end(visibility=2)
                self.send(200,{"status":"OK","output":result})
            except ClusterError as e:self.send(503 if e.code=="CLOUD_UNAVAILABLE" else 400,{"status":"ERROR","error":e.as_dict()})
            except (ValueError,TypeError):self.send(400,{"status":"ERROR","error":{"code":"INVALID_ARGUMENT"}})
            return
        if self.path not in ("/api/v1/commands","/admin/v1/audit"):
            self.send(404,{"error":"NOT_FOUND"}); return
        if (self.path=="/admin/v1/audit")!=(role=="admin"):
            self.send(403,{"status":"ERROR","error":{"code":"ACCESS_DENIED"}}); return
        try:
            req=json.loads(body)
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
    lock=StateLock(Path(args.state))
    try:lock.acquire()
    except OSError:p.error("State directory already in use by another service")
    try:s=Server(args.port,Core(args.state),tokens)
    except BaseException:lock.close();raise
    # Display locally only; do not send this output to AI agents or logs.
    print("Trusted-local development mode; no OS isolation. UI: http://127.0.0.1:"+str(args.port),flush=True)
    for role,token in tokens.items():
        if not os.environ.get("CLUSTER_"+role.upper()+"_TOKEN"): print(role+" token: "+token,flush=True)
    try: s.serve_forever()
    except KeyboardInterrupt: pass
    finally: s.server_close(); s.core.db.close(); lock.close()
if __name__=="__main__": main()

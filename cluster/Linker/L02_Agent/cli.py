import argparse, base64, json, os, sys, urllib.request, urllib.error, uuid
from ...contracts import REGISTRY,GUIDES,VERSION
def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if argv==["--version"]: print(VERSION); return 0
    if not argv: print(json.dumps(REGISTRY,indent=2)); return 0
    r=argv[0].lower()
    if len(argv)==1 and r in REGISTRY: print(json.dumps(REGISTRY[r])); return 0
    if len(argv)==2 and r in REGISTRY and argv[1].lower() in REGISTRY[r]:
        print("Usage: cluster "+r+" "+argv[1].lower()+" CHILD [OPTIONS]"); return 0
    if len(argv)<3:
        print(json.dumps({"status":"ERROR","error":{"code":"CLI_CHILD_REQUIRED","guide":"Supply ROOT FATHER CHILD."}}),file=sys.stderr);return 2
    p=argparse.ArgumentParser(prog="cluster",exit_on_error=False)
    p.add_argument("--json",action="store_true");p.add_argument("--operation-id")
    p.add_argument("--account");p.add_argument("--path");p.add_argument("--mask",type=int);p.add_argument("--expected-version")
    p.add_argument("--cascade",action="store_true");p.add_argument("--create",action="store_true")
    p.add_argument("--stdin",action="store_true");p.add_argument("--confirm",action="store_true")
    p.add_argument("--approve",choices=["true","false"]);p.add_argument("--query")
    try:
        opts,unknown=p.parse_known_args(argv[3:])
        if unknown: raise ValueError("Unknown option")
    except (ValueError,argparse.ArgumentError):
        print(json.dumps({"status":"ERROR","error":{"code":"CLI_OPTION_UNKNOWN","guide":"Check command options."}}),file=sys.stderr); return 2
    o={k:v for k,v in vars(opts).items() if k not in ("json","operation_id","stdin") and v is not None and v is not False}
    if opts.approve is not None: o["approve"]=opts.approve=="true"
    if opts.expected_version is not None and argv[1].lower()=="permission":
        try:o["expected_version"]=int(opts.expected_version)
        except ValueError: print("Expected policy version must be an integer",file=sys.stderr);return 2
    if opts.stdin:
        b=sys.stdin.buffer.read(8*1024*1024+1)
        if len(b)>8*1024*1024: print("Input too large",file=sys.stderr);return 4
        o["data"]=base64.b64encode(b).decode()
    req={"root":r,"father":argv[1].lower(),"child":argv[2],"options":o,"operation_id":opts.operation_id or uuid.uuid4().hex}
    token=os.environ.get("CLUSTER_TOKEN","")
    # Fixed loopback destination; no redirect forwarding of authorization.
    endpoint="http://127.0.0.1:"+str(int(os.environ.get("CLUSTER_PORT","8000")))+("/admin/v1/audit" if os.environ.get("CLUSTER_ROLE")=="admin" else "/api/v1/commands")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request=urllib.request.Request(endpoint,json.dumps(req).encode(),{"Authorization":"Bearer "+token,"Content-Type":"application/json"})
    try:
        try:
            with opener.open(request,timeout=30) as response: result=json.load(response)
        except urllib.error.HTTPError as e: result=json.load(e)
    except (OSError,ValueError):
        result={"status":"ERROR","error":{"code":"GATEWAY_UNAVAILABLE","guide":GUIDES["GATEWAY_UNAVAILABLE"][1],"exit_code":5},"operation_id":req["operation_id"]}
    print(json.dumps(result,ensure_ascii=False,indent=2),file=sys.stdout if result.get("status")=="OK" else sys.stderr)
    if result.get("status")=="OK":return 0
    err=result.get("error",{});return err.get("exit_code",GUIDES.get(err.get("code"),(5,""))[0]) if isinstance(err,dict) else 5
if __name__=="__main__":sys.exit(main())

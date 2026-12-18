"""UI Linker: cookie transport, account boundary and canonical audit chain."""
import uuid
from http.cookies import SimpleCookie, CookieError
from ...contracts import ClusterError, fail
from ...audit import Chain
from ..L05_Log.queries import account_logs
from ...Plugin.P07_UnifiedLog.Task.storage import query
from ...Plugin.P03_Mount.Task import workspaces
from ...Plugin.P06_SessionTask.Task.accounts import TTL, SESSION_TTL
from ...Plugin.P06_SessionTask.Task import agents

def cookie(handler,key):
    jar=SimpleCookie()
    try:jar.load(handler.headers.get("Cookie",""))
    except CookieError:return None
    value=jar[key].value if key in jar else None
    return value if value and len(value)<=128 else None

def header(key,value,age):
    return f"{key}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}"

def handle(handler,action,data):
    store=handler.server.accounts; raw=cookie(handler,"cluster_session")
    guest=cookie(handler,"cluster_visitor"); account=store.session(raw)
    if action=="guest-info":
        return {"status":"OK","output":store.guest_info(guest)},[]
    if action=="session":
        if not account:fail("AUTH_REQUIRED","Sign in to continue.")
        restored=store.guest_info(guest) if account["kind"]=="visitor" and guest else None
        headers=[header("cluster_visitor",guest,TTL)] if restored and restored["id"]==account["id"] else []
        return {"status":"OK","output":account},headers
    if action in ("agent-issue","agent-list","agent-revoke","approval-list","approval-decision","device-list","device-revoke"):
        if not account:fail("AUTH_REQUIRED","Sign in to continue.")
        aid=account["id"]
        if action=="agent-issue":out=agents.issue(store.db,aid)
        elif action=="agent-list":out=agents.listing(store.db,aid)
        elif action=="agent-revoke":agents.revoke(store.db,aid,data.get("id"));out={"revoked":True}
        elif action=="device-list":out=agents.list_devices(store.db,aid)
        elif action=="device-revoke":out=agents.revoke_device(store.db,aid,data.get("id"))
        elif action=="approval-list":out=agents.approvals(store.db,aid)
        else:out=agents.decide(store.db,aid,data.get("id"),data.get("approve"))
        return {"status":"OK","output":out},[]
    if action=="workspace-command":
        if not account:fail("AUTH_REQUIRED","Sign in to continue.")
        return {"status":"OK","output":workspaces.command(store.db,account["id"],data)},[]
    if action=="log-page":
        if not account:fail("AUTH_REQUIRED","Sign in to continue.")
        return {"status":"OK","output":query(store.db,actor=account["id"],before=data.get("before"),limit=data.get("limit",25),filters=data.get("filters"),run=data.get("run"),through=data.get("through"),stats=data.get("stats",False))},[]
    if action=="logs":
        if not account:fail("AUTH_REQUIRED","Sign in to continue.")
        return {"status":"OK","output":account_logs(store.db,account)},[]
    if action not in ("register","login","guest","logout"):fail("INVALID_ARGUMENT","Unknown account action.")
    op=uuid.uuid4().hex
    c=Chain(store.db,account["id"] if account else "anonymous",op,"AUTH_"+action.upper())
    c.event("ST_AUTH_START","Account request received",visibility=2,kind="REQUEST_RECEIVED")
    try:
        if action=="logout":
            if not account:fail("AUTH_REQUIRED","Sign in to continue.")
            store.logout(raw); headers=[header("cluster_session","",0)]
        else:
            account,session,visitor=store.enter(action,data,guest,raw)
            headers=[header("cluster_session",session,SESSION_TTL)]
            if visitor:headers.append(header("cluster_visitor",visitor,TTL))
        c.actor=account["id"]
        c.event("ST_AUTH_START","Account action validated",visibility=3,kind="CHAIN_START")
        c.event("ST_AUTH_SESSION","Account session "+("revoked" if action=="logout" else "issued"),visibility=3)
        c.end(visibility=3)
        return {"status":"OK","output":account,"chain_run_id":c.run},headers
    except ClusterError as e:
        mask=3 if account else 2
        c.event("ST_AUTH_START","Account action received",visibility=mask,kind="CHAIN_START")
        event=c.event("ST_AUTH_REJECT","Account action rejected","ERROR",mask,e.code)
        c.end("ERROR",mask,e.code)
        return {"status":"ERROR","error":e.as_dict(),"chain_run_id":c.run,"event_id":event["event_id"]},[]

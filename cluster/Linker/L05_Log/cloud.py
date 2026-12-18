"""Read-only cloud audit adapter. DB credential is server-side only."""
from urllib.parse import urlsplit,parse_qs
import os
from ...contracts import fail

def reader_url():
    dsn=os.environ.get("CLUSTER_NEON_AUDIT_URL","")
    u=urlsplit(dsn)
    if u.scheme not in ("postgresql","postgres") or not u.hostname or not u.hostname.endswith(".neon.tech") or parse_qs(u.query).get("sslmode")!=["verify-full"]:
        fail("CLOUD_UNAVAILABLE","Configure a dedicated Neon audit reader with TLS verify-full.")
    return dsn

def page(conn,opts):
    allowed={"before","through","limit","actor","run"}
    limit=opts.get("limit",25);before=opts.get("before");through=opts.get("through")
    if set(opts)-allowed or type(limit) is not int or not 1<=limit<=500 or any(v is not None and (type(v) is not int or v<0) for v in (before,through)):
        fail("INVALID_ARGUMENT","Invalid cloud log query.")
    for k in ("actor","run"):
        if k in opts and (not isinstance(opts[k],str) or not 1<=len(opts[k])<=128):fail("INVALID_ARGUMENT","Invalid cloud log filter.")
    if through is None:
        through=conn.execute("SELECT coalesce(max(sequence),0) FROM cluster_new.admin_log_events").fetchone()[0]
    clauses=["e.visibility IN (2,3)","e.sequence<=%s"];args=[through]
    if before is not None:clauses.append("e.sequence<%s");args.append(before)
    for k,col in (("actor","actor_id"),("run","chain_run_id")):
        if k in opts:clauses.append("e."+col+"=%s");args.append(opts[k])
    sql="SELECT e.sequence,t.body,e.occurrence FROM cluster_new.admin_log_events e JOIN cluster_new.log_templates t ON t.template_hash=e.template_hash WHERE "+" AND ".join(clauses)+" ORDER BY e.sequence DESC LIMIT %s"
    rows=conn.execute(sql,(*args,limit+1)).fetchall()
    events=[{**r[1],**r[2]} for r in rows[:limit]]
    parents=list({e.get("parent_span_id") for e in events}-{None})
    if parents:
        visible={r[0] for r in conn.execute("SELECT event_id FROM cluster_new.admin_log_events WHERE visibility IN (2,3) AND sequence<=%s AND event_id=ANY(%s)",(through,parents))}
        for e in events:
            if e.get("parent_span_id") not in visible:e["parent_span_id"]=None
    return {"events":events,"next_cursor":rows[limit-1][0] if len(rows)>limit else None,"through":through,"summary":None,"source":"neon"}

def remote_page(opts):
    dsn=reader_url()
    try:
        import psycopg
        with psycopg.connect(dsn,connect_timeout=5,options="-c default_transaction_read_only=on -c statement_timeout=5000") as conn:
            return page(conn,opts)
    except ImportError:fail("CLOUD_UNAVAILABLE","Install the optional Neon dependency.")
    except Exception as e:
        from ...contracts import ClusterError
        if isinstance(e,ClusterError):raise
        fail("CLOUD_UNAVAILABLE","Cloud audit reader unavailable; check configuration locally.")

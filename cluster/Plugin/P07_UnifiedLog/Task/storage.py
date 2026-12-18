"""Lossless dictionary compression: one occurrence, one reusable template, two views."""
import hashlib, json

STATIC={"schema_version","severity","category","project_id","plugin_id","task_id","chain_id","chain_version","visibility_mask","classification_version","event","status","error_code","message","source_file","source_line"}
def canonical(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"))

def event_digest(event):
    return hashlib.sha256(canonical(event).encode()).hexdigest()

def insert(db,event):
    template=canonical({k:v for k,v in event.items() if k in STATIC})
    occurrence=canonical({k:v for k,v in event.items() if k not in STATIC})
    key=hashlib.sha256(template.encode()).hexdigest()
    db.execute("INSERT OR IGNORE INTO log_templates VALUES(?,?)",(key,template))
    db.execute("INSERT INTO log_occurrences(id,run,actor,visibility,stamp,template,occurrence) VALUES(?,?,?,?,?,?,?)",
        (event["event_id"],event["chain_run_id"],event["actor_id"],event["visibility_mask"],event["timestamp_utc"],key,occurrence))
    db.execute("INSERT INTO log_integrity VALUES(?,?)",(event["event_id"],event_digest(event)))

def initialize(db):
    # Transactional DDL and data migration, including old dual-destination copies.
    db.execute("BEGIN IMMEDIATE")
    try:
        new_integrity=not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='log_integrity'").fetchone()
        db.execute("CREATE TABLE IF NOT EXISTS log_integrity(id TEXT PRIMARY KEY,digest TEXT NOT NULL)")
        for sql in (
            "CREATE TABLE IF NOT EXISTS log_templates(hash TEXT PRIMARY KEY,body TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS log_occurrences(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,run TEXT NOT NULL,actor TEXT NOT NULL,visibility INTEGER NOT NULL,stamp TEXT NOT NULL,template TEXT NOT NULL REFERENCES log_templates(hash),occurrence TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS log_actor_seq ON log_occurrences(actor,seq DESC)",
            "CREATE INDEX IF NOT EXISTS log_run_seq ON log_occurrences(run,seq)",
            "CREATE INDEX IF NOT EXISTS log_stamp ON log_occurrences(stamp)",
            "CREATE INDEX IF NOT EXISTS log_visibility_seq ON log_occurrences(visibility,seq DESC)",
            "CREATE INDEX IF NOT EXISTS log_admin_seq ON log_occurrences(seq DESC) WHERE visibility & 2 != 0",
            "CREATE INDEX IF NOT EXISTS log_local_actor_seq ON log_occurrences(actor,seq DESC) WHERE visibility & 1 != 0",
        ):db.execute(sql)
        types=dict(db.execute("SELECT name,type FROM sqlite_master WHERE name IN ('local_events','admin_events')"))
        if types.get("local_events")=="table" or types.get("admin_events")=="table":
            names=[name for name in ("local_events","admin_events") if types.get(name)=="table"]
            source=" UNION ALL ".join("SELECT body FROM "+name for name in names)
            for (body,) in db.execute("SELECT body FROM ("+source+") ORDER BY json_extract(body,'$.timestamp_utc'),json_extract(body,'$.monotonic_ns'),json_extract(body,'$.event_id')"):
                event=json.loads(body)
                pair=db.execute("SELECT t.body,o.occurrence FROM log_occurrences o JOIN log_templates t ON o.template=t.hash WHERE o.id=?",(event["event_id"],)).fetchone()
                if pair:
                    if {**json.loads(pair[0]),**json.loads(pair[1])}!=event:raise ValueError("Conflicting legacy event copies")
                else:insert(db,event)
            for name in names:db.execute("DROP TABLE "+name)
        db.execute("CREATE VIEW IF NOT EXISTS log_events AS SELECT o.seq,o.id,o.run,o.actor,o.visibility,o.stamp,substr(t.body,1,length(t.body)-1)||','||substr(o.occurrence,2) AS body FROM log_occurrences o JOIN log_templates t ON o.template=t.hash")
        for name,mask in (("local_events",1),("admin_events",2)):
            db.execute(f"CREATE VIEW IF NOT EXISTS {name} AS SELECT id,run,body FROM log_events WHERE visibility & {mask} != 0")
        if new_integrity:
            # Migration establishes a baseline for old events, not proof of historical authenticity.
            for ident,body in db.execute("SELECT id,body FROM log_events"):
                db.execute("INSERT OR IGNORE INTO log_integrity VALUES(?,?)",(ident,event_digest(json.loads(body))))
        db.commit()
    except BaseException:
        db.rollback();raise

FIELDS={"USER ID":"actor","Chain Run ID":"run","Category":"category","Plugin":"plugin_id","Task":"task_id","Error Code":"error_code","Severity":"severity","Trace ID":"trace_id","Operation ID":"operation_id"}
def query(db,admin=False,actor=None,run=None,before=None,limit=25,filters=None,through=None,stats=False):
    from ....contracts import fail
    if type(limit) is not int or not 1<=limit<=500:fail("INVALID_ARGUMENT","Log limit must be 1–500.")
    if before is not None and (type(before) is not int or before<1):fail("INVALID_ARGUMENT","Invalid log cursor.")
    if through is not None and (type(through) is not int or through<0):fail("INVALID_ARGUMENT","Invalid log snapshot.")
    if run is not None and (not isinstance(run,str) or len(run)>128):fail("INVALID_ARGUMENT","Invalid chain ID.")
    if filters is not None and (not isinstance(filters,list) or len(filters)>12):fail("INVALID_ARGUMENT","At most twelve log filters.")
    where=["visibility & 2 != 0" if admin else "visibility & 1 != 0"]; args=[]
    if actor:where.append("actor=?");args.append(actor)
    elif not admin:where.append("actor IN ('owner','agent')")
    if run:where.append("run=?");args.append(run)
    if through is None:through=db.execute("SELECT coalesce(max(seq),0) FROM log_occurrences").fetchone()[0]
    where.append("seq<=?");args.append(through)
    for f in filters or []:
        if not isinstance(f,dict) or not isinstance(f.get("type"),str) or not isinstance(f.get("q"),str) or len(f["q"])>256:fail("INVALID_ARGUMENT","Invalid log filter.")
        kind=f["type"]
        if "hour" in f:
            if type(f["hour"]) is not int or not 0<=f["hour"]<24:fail("INVALID_ARGUMENT","Invalid hour.")
            where.append("CAST(strftime('%H',stamp,'+8 hours') AS INTEGER)=?");args.append(f["hour"]);continue
        if kind=="ALL":expression="body"
        elif kind=="TIME":expression="strftime('%Y-%m-%dT%H:%M:%S',stamp,'+8 hours')"
        elif kind=="HTTP":expression="CASE WHEN json_extract(body,'$.category')='HTTP' THEN coalesce(json_extract(body,'$.attributes.method'),'')||' '||coalesce(json_extract(body,'$.attributes.status_code'),'')||' '||coalesce(json_extract(body,'$.attributes.route'),'') END"
        elif kind in FIELDS:
            field=FIELDS[kind];expression=field if field in ("actor","run") else "json_extract(body,'$."+field+"')"
        else:fail("INVALID_ARGUMENT","Unknown log filter.")
        where.append("instr(lower(coalesce("+expression+",'')),lower(?))>0");args.append(f["q"])
    summary=None
    if stats is True:
        counts=db.execute("SELECT count(*),coalesce(sum(json_extract(body,'$.category')='HTTP'),0),coalesce(sum(json_extract(body,'$.severity')='ERROR'),0),count(DISTINCT run) FROM log_events WHERE "+" AND ".join(where),args).fetchone()
        hours=[0]*24
        for hour,n in db.execute("SELECT CAST(strftime('%H',stamp,'+8 hours') AS INTEGER),count(*) FROM log_events WHERE "+" AND ".join(where)+" GROUP BY 1",args):
            if hour is not None:hours[hour]=n
        summary=dict(zip(("total","http","errors","runs"),counts));summary["hours"]=hours
    if before:where.append("seq<?");args.append(before)
    rows=db.execute("SELECT seq,body FROM log_events WHERE "+" AND ".join(where)+" ORDER BY seq DESC LIMIT ?",[*args,limit+1]).fetchall()
    events=[json.loads(r[1]) for r in rows[:limit]]
    # Keep cross-page parents, but never reveal IDs from a different projection.
    parents={e.get("parent_span_id") for e in events}-{None}
    if parents:
        scope=["visibility & ? != 0"]; params=[2 if admin else 1]
        if actor:scope.append("actor=?");params.append(actor)
        elif not admin:scope.append("actor IN ('owner','agent')")
        visible={r[0] for r in db.execute("SELECT id FROM log_occurrences WHERE "+" AND ".join(scope)+" AND id IN ("+",".join("?" for _ in parents)+")",[*params,*parents])}
        for e in events:
            if e.get("parent_span_id") not in visible:e["parent_span_id"]=None
    return {"events":events,"next_cursor":rows[limit-1][0] if len(rows)>limit else None,"through":through,"summary":summary}

def verify_page(db,after=0,limit=100,through=None):
    """Administrator-only, bounded consistency inspection; not a signed ledger."""
    from ....contracts import fail
    if type(after) is not int or after<0 or type(limit) is not int or not 1<=limit<=500 or (through is not None and (type(through) is not int or through<0)):
        fail("INVALID_ARGUMENT","Invalid integrity cursor or limit.")
    if through is None:
        through=db.execute("SELECT coalesce(max(seq),0) FROM log_occurrences WHERE visibility & 2 != 0").fetchone()[0]
    rows=db.execute("SELECT o.seq,o.id,o.run,o.actor,o.visibility,o.stamp,o.template,t.body,o.occurrence,i.digest FROM log_occurrences o LEFT JOIN log_templates t ON t.hash=o.template LEFT JOIN log_integrity i ON i.id=o.id WHERE o.visibility & 2 != 0 AND o.seq>? AND o.seq<=? ORDER BY o.seq LIMIT ?",(after,through,limit+1)).fetchall()
    issues=[]
    for seq,ident,run,actor,visibility,stamp,key,template,occurrence,stored in rows[:limit]:
        try:
            e={**json.loads(template),**json.loads(occurrence)}
            if hashlib.sha256(template.encode()).hexdigest()!=key or event_digest(e)!=stored or (e["event_id"],e["chain_run_id"],e["actor_id"],e["visibility_mask"],e["timestamp_utc"])!=(ident,run,actor,visibility,stamp):
                raise ValueError()
            parent=e.get("parent_span_id")
            if parent:
                prior=db.execute("SELECT seq,run FROM log_occurrences WHERE id=?",(parent,)).fetchone()
                if not prior or prior[0]>=seq or prior[1]!=run:raise ValueError()
        except (TypeError,ValueError,KeyError):
            issues.append({"event_id":ident,"code":"LOG_INTEGRITY_MISMATCH"})
    return {"checked":min(len(rows),limit),"issues":issues,"valid":not issues,"through":through,"next_cursor":rows[limit-1][0] if len(rows)>limit else None,"scope":"admin","assurance":"local_consistency_not_signed"}

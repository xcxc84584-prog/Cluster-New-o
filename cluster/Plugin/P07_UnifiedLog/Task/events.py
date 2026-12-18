"""One canonical event envelope, two disjoint query projections."""
import datetime, inspect, json, time, uuid
from pathlib import Path
PACKAGE_ROOT=Path(__file__).resolve().parents[3]
def source_name(filename):
    path=Path(filename).resolve()
    try:return "cluster/"+path.relative_to(PACKAGE_ROOT).as_posix()
    except ValueError:return path.name

def canonical(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"))
class Chain:
    def __init__(self,db,actor,op,chain_id="EC-01",resource=None):
        self.db=db; self.actor=actor; self.op=op; self.run=uuid.uuid4().hex
        self.chain_id=chain_id; self.seq=0; self.prev=None; self.resource=resource
        self.started=time.monotonic_ns()
    def event(self,task,message,status="OK",visibility=1,error=None,kind="TASK_END",duration=None):
        # Only server-controlled messages and codes; never log raw payload or path.
        frame=inspect.currentframe().f_back
        self.seq+=1; eid=uuid.uuid4().hex
        e={"schema_version":1,"event_id":eid,"timestamp_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
           "monotonic_ns":time.monotonic_ns(),"severity":"ERROR" if error else "INFO","category":"EC",
           "project_id":"cluster","plugin_id":task.split("_")[0],"task_id":task,
           "chain_id":self.chain_id,"chain_run_id":self.run,"chain_version":1,"trace_id":self.run,
           "span_id":eid,"parent_span_id":self.prev,"execution_id":eid,"operation_id":self.op,
           "actor_id":self.actor,"session_id":None,"resource_id":self.resource,
           "visibility_mask":visibility,"classification_version":1,"policy_version":None,
           "event":kind,"status":status,"error_code":error,"message":message,
           "duration_ms":duration,"source_file":source_name(frame.f_code.co_filename),
           "source_line":frame.f_lineno,"attributes":{"sequence":self.seq,"attempt":1,"iteration":None,"depends_on":[]}}
        body=canonical(e)
        with self.db:
            if visibility&1: self.db.execute("INSERT INTO local_events VALUES(?,?,?)",(eid,self.run,body))
            if visibility&2: self.db.execute("INSERT INTO admin_events VALUES(?,?,?)",(eid,self.run,body))
        self.prev=eid
        return e
    def end(self,status="OK",visibility=1,error=None):
        self.event("ST_T010","Operation finished",status,visibility,error,"CHAIN_END",
                   (time.monotonic_ns()-self.started)/1e6)
def projection(db,admin=False,run=None,actor=None):
    table="admin_events" if admin else "local_events"
    clauses=[]; params=[]
    if run: clauses.append("run=?"); params.append(run)
    if actor: clauses.append("json_extract(body,'$.actor_id')=?"); params.append(actor)
    elif not admin: clauses.append("json_extract(body,'$.actor_id') IN ('owner','agent')")
    rows=db.execute("SELECT body FROM "+table+(" WHERE "+" AND ".join(clauses) if clauses else "")+" ORDER BY rowid DESC LIMIT 5000",params).fetchall()
    events=[json.loads(r[0]) for r in reversed(rows)]
    visible={e["event_id"] for e in events}
    for e in events:
        if e["parent_span_id"] not in visible: e["parent_span_id"]=None
    return events

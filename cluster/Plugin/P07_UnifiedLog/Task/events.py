"""One canonical event envelope, two disjoint query projections."""
import datetime, inspect, json, time, uuid
from .storage import insert,query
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
        self.chain_id=chain_id; self.seq=0; self.prev=None; self.resource=resource; self.session=None
        self.started=time.monotonic_ns();self.visibility_floor=0
    def event(self,task,message,status="OK",visibility=1,error=None,kind="TASK_END",duration=None):
        # Only server-controlled messages and codes; never log raw payload or path.
        frame=inspect.currentframe().f_back
        visibility=2 if self.visibility_floor==2 else visibility|self.visibility_floor
        self.seq+=1; eid=uuid.uuid4().hex
        e={"schema_version":1,"event_id":eid,"timestamp_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
           "monotonic_ns":time.monotonic_ns(),"severity":"ERROR" if error else "INFO","category":"EC",
           "project_id":"cluster","plugin_id":task.split("_")[0],"task_id":task,
           "chain_id":self.chain_id,"chain_run_id":self.run,"chain_version":1,"trace_id":self.run,
           "span_id":eid,"parent_span_id":self.prev,"execution_id":eid,"operation_id":self.op,
           "actor_id":self.actor,"session_id":self.session,"resource_id":self.resource,
           "visibility_mask":visibility,"classification_version":1,"policy_version":None,
           "event":kind,"status":status,"error_code":error,"message":message,
           "duration_ms":duration,"source_file":source_name(frame.f_code.co_filename),
           "source_line":frame.f_lineno,"attributes":{"sequence":self.seq,"attempt":1,"iteration":None,"depends_on":[]}}
        with self.db: insert(self.db,e)
        self.prev=eid
        return e
    def end(self,status="OK",visibility=1,error=None):
        self.event("ST_T010","Operation finished",status,visibility,error,"CHAIN_END",
                   (time.monotonic_ns()-self.started)/1e6)
def projection(db,admin=False,run=None,actor=None):
    # Legacy CLI contract (bounded 5000), new UI uses cursor pages.
    events=[]; cursor=None
    while len(events)<5000:
        result=query(db,admin=admin,actor=actor,run=run,before=cursor,limit=min(500,5000-len(events)))
        events.extend(result["events"]);cursor=result["next_cursor"]
        if cursor is None:break
    events.reverse()
    visible={e["event_id"] for e in events}
    for e in events:
        if e["parent_span_id"] not in visible: e["parent_span_id"]=None
    return events

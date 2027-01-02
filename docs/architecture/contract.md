# Integration contract

The wire format is defined in [sentinel.proto](../../proto/sentinel.proto) and the browser API in [openapi.yaml](../openapi.yaml). This page records the rules both sides rely on that neither file can express.

## Ingestion v1

- A sensor calls Publish over mutual TLS. The client certificate Common Name must equal batch.agent and one DNS SAN must equal batch.host.
- Agent, host and event IDs use ASCII letters, digits, dot, underscore or hyphen, 1–64 bytes.
- A batch holds at most 256 events and 1 MiB. One invalid record rejects the whole batch.
- Event time is UTC in Unix milliseconds. Unknown strings are empty, unknown ports are zero and an unknown parent is absent.
- An empty batch is a heartbeat. Sensors send one at least every 10 seconds. The console reports a sensor offline after 30 seconds.
- Retries keep the same event IDs. The receipt counts new records only.

## HTTP v1

All endpoints under /api. GET /session returns {demo:boolean, role:"admin"|"viewer"|"anonymous"}. Demo grants local admin. POST /session {token:string} creates an HttpOnly cookie. DELETE /session signs out. Same-origin writes with JSON. Errors {error:string}. GET /stream emits default SSE messages as refresh hints. GET /health reports {ok:boolean}. GET /metrics?since=ms returns {hosts,agents,processes,connections,detections,rate,events,trend:[{timestamp,events,connections}]}, all numbers, active host and agent counts, events per second.

GET /events, /connections, /processes, /detections, /agents, /hosts, /rules return {items:T[],total:number}. Event history filters since, until (ms), q, host, process, container, type, pid. Detections also severity, status. Pagination limit (1–500), offset, sort=asc|desc by time (default newest). JSON numbers including timestamps.
- Event {id,type,timestamp,host,agent,pid,ppid,process,container,protocol,src,sport,dst,dport,state} with nullable ppid. Connections are connect events. Processes are latest observed events per host and PID, including exits.
- Agent {agent,host,version,capabilities:string[],observed,transmitted,dropped,queued,capacity,uptime,online:boolean,lastSeen}.
- Rule {id,name,description,severity:"low"|"medium"|"high"|"critical",enabled:boolean,version:number,kind:"destination"|"process"|"burst",value:string,rationale,falsePositives,investigation}. Kinds match connect events by exact destination IP, process name, or threshold count per process in 60s respectively. Admin PUT /rules/{id} with full rule and current version (0 for new).
- Detection {id,timestamp,status:"open"|"acknowledged",rule:Rule,event:Event}. Admin POST /detections/{id}/ack with {}.

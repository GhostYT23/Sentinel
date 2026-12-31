# Integration contract

A Linux probe feeds a bounded Rust dispatcher (A). Publish v1 over mTLS to a Go monolith (B). The client certificate Common Name identifies the agent and must match batch.agent. IDs and host names are ASCII letters, digits, dot, underscore or hyphen, 1–64 bytes. Heartbeat every 10 seconds, offline after 30 seconds. Batch up to 256 events and 1 MiB. Event time is UTC Unix milliseconds. Unknown strings are empty, unknown ports zero. The server persists validated metadata to ClickHouse, evaluates rules and serves same-origin JSON and SSE to React (C). Demo runs entirely separately in memory without an ingestion listener. Deployment, CI and reproducibility belong to D. Independent audit E follows integration. Each engineer edits owned paths only. Use rustfmt, gofmt, strict TypeScript and Conventional Commits. No credentials in source, URLs or browser storage.

## HTTP v1

All endpoints under /api. GET /session returns {demo:boolean, role:"admin"|"viewer"|"anonymous"}. Demo grants local admin. POST /session {token:string} creates an HttpOnly cookie. DELETE /session signs out. Same-origin writes with JSON. Errors {error:string}. GET /stream emits default SSE messages as refresh hints. GET /health reports {ok:boolean}. GET /metrics?since=ms returns {hosts,agents,processes,connections,detections,rate,events,trend:[{timestamp,events,connections}]}, all numbers, active host and agent counts, events per second.

GET /events, /connections, /processes, /detections, /agents, /hosts, /rules return {items:T[],total:number}. Event history filters since, until (ms), q, host, process, container, type, pid. Detections also severity, status. Pagination limit (1–500), offset, sort=asc|desc by time (default newest). JSON numbers including timestamps.
- Event {id,type,timestamp,host,agent,pid,ppid,process,container,protocol,src,sport,dst,dport,state} with nullable ppid. Connections are connect events. Processes are latest observed events per host and PID, including exits.
- Agent {agent,host,version,capabilities:string[],observed,transmitted,dropped,queued,capacity,uptime,online:boolean,lastSeen}.
- Rule {id,name,description,severity:"low"|"medium"|"high"|"critical",enabled:boolean,version:number,kind:"destination"|"process"|"burst",value:string,rationale,falsePositives,investigation}. Kinds match connect events by exact destination IP, process name, or threshold count per process in 60s respectively. Admin PUT /rules/{id} with full rule and current version (0 for new).
- Detection {id,timestamp,status:"open"|"acknowledged",rule:Rule,event:Event}. Admin POST /detections/{id}/ack with {}.

## Milestones and acceptance

Freeze schema, compile probes and test delivery, test ingestion and persistence, exercise the dashboard with deterministic demo records, integrate with deployment and test credentials, benchmark, audit and repeat regressions, then check release gates. Require observed evidence for kernel, database, browser and CI separately. Track results in docs/verification.md.

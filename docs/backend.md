# Operating the Go service

One service owns one ClickHouse journal. Use a single replica. All signed-in users belong to the same trust domain and can read all hosts. Use separate deployments for separate organizations.

## Local build

Install Go 1.26 and protoc with proto3 optional-field support. Put the Go binary directory on PATH. From the repository root, build the dashboard, generate the untracked bindings and run the local demo.

```sh
(cd frontend && npm ci && npm run build)
cd backend
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.11
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.1
./generate.sh
go test ./...
go run ./cmd/sentinel -demo
```

Open http://127.0.0.1:8090. The demo has anonymous administration. Keep it on loopback. It never loads credentials, listens for agents or contacts ClickHouse. Synthetic batches traverse normalization and policy evaluation in memory. Restarting resets changes.

## Real service

Build the frontend and generate the bindings as above. The following example runs from the repository root. Start a private ClickHouse instance first. For a local lab, `scripts/lab-keys.sh` issues test credentials in a fresh directory. Configure the database user with the corresponding password.

```sh
(cd backend && go run ./cmd/sentinel \
  -secrets ../.local/pki/server -static ../frontend/dist \
  -http 127.0.0.1:8090 -grpc 127.0.0.1:9443 \
  -clickhouse http://127.0.0.1:8123 -db-user sentinel -retention 30)
```

Use HTTPS and trust the server CA on the dashboard client. Both listeners enforce TLS 1.3. The server directory needs a certificate and key in server.crt and server.key, the trusted client issuer in ca.crt and three distinct random secrets of 32–1024 bytes in admin.token, viewer.token and db.password. Restrict the directory to the service account. Rotate by replacing files, updating dependent clients and restarting. Restart invalidates browser sessions. Issue each agent a dedicated client certificate with its exact agent ID as Common Name and its host as a DNS SAN. The backend checks both on every RPC. Compromised agents can still fabricate metadata for their own identity.

The database endpoint uses Basic authentication. Use HTTPS with a trusted server certificate for remote databases. Plain HTTP is permitted on loopback or by explicit `-allow-http-db` for an isolated local container network. Keep the database unpublished. Grant the dedicated user CREATE TABLE, INSERT and SELECT for the journal in its default database. Startup applies [migration 001](../backend/migrations/001_journal.sql) and fails closed on migration or hydration errors.

## Data path and limits

- Each authenticated Publish carries at most 256 records and 1 MiB. An empty batch registers or refreshes inventory. Agent timestamps can lead server time by at most 60 seconds. A bad record rejects the entire batch. [The integration contract](architecture/contract.md) defines fields and API operations.
- Up to eight Publish calls enter processing concurrently. Each writer waits up to 750 ms for the single commit slot. Busy requests receive ResourceExhausted. Database errors return Unavailable. A failed append leaves the prior in-memory view intact. Readers continue using that view. Check GET /api/health for database connectivity.
- The journal appends JSONEachRow records in one insert per mutation, including the agent snapshot, accepted observations and triggered detections. ClickHouse may have committed an insert even if its response was lost. Retry with unchanged event IDs. The live projection deduplicates by agent and event ID within its bounded window. On restart the service selects the highest revision for each key. Delayed replays after eviction can be accepted again.
- The journal is append-only for observations. An outcome is its own row, and the service joins it to its connect in memory, both live and after a restart. Stored detections keep their original evidence and show the current outcome while the connect remains projected. Upgrade the server before the sensors.
- The API projects the latest 50,000 accepted events and 5,000 detections, up to 1,024 agents and 64 rules. Outcome events count toward the 50,000. Older retained journal rows require a separate authorized ClickHouse query. Metrics and search reflect the projection only. Restart queries read only what the projection holds, so their memory does not grow with the journal. Restoring from 2 million rows with 600-byte names, far above typical records, peaked near 53 MiB of the 256 MiB query budget. Their duration still grows with the number of retained rows, against an eight-second limit. Frequent small inserts can pressure MergeTree merges.
- Retention ranges from 1 to 365 days. Each journal row stores an expiration computed at insertion from its original timestamp. Changing retention affects new expirations and the API cutoff. Existing database expiry dates remain unchanged. ClickHouse deletes expired rows asynchronously during merges. Rule revisions use the maximum DateTime expiry. Backups need a separate lifecycle.
- Process results show the latest matching event per host and PID, ignoring outcomes. PID reuse and missing exit events limit liveness inference. The metrics rate is the observed event count divided by the selected duration. Online status comes from server arrival time, with a 30-second cutoff.

## Policies and administration

The destination rule compares a normalized IP. The process rule compares a case-sensitive process name. Burst rules fire when a process reaches a threshold from 2 to 500 TCP observations within 60 seconds. Out-of-order events cannot rewind the burst window. Process lifecycle events reset it. Outcomes neither reset it nor count toward any rule. Detections preserve the triggering event and policy version. Acknowledgment records review without erasing evidence. A detection alone cannot establish malicious intent.

Both roles can read. Only admins can replace policies or acknowledge detections. Submit the current rule version to update, or zero to create. A stale version or a new rule with a used ID returns 409. An invalid rule returns 400 and names the field. Names hold up to 96 characters and descriptive texts up to 512, line breaks included. Successful administrative writes record a random session audit ID and the target ID in structured logs. Rejected sign-ins record the remote address, never the submitted token. Rejected sensors record the name in their verified certificate at most once a minute. Role tokens are shared credentials, so audit IDs correlate sessions only. Cookies expire in one hour. The dashboard allows 16 simultaneous query or mutation handlers and 64 live streams. Per-IP fixed windows limit login attempts to 12 and other API calls to 1,200 per minute. Requests behind one proxy share that quota. JSON mutations have a 16 KiB limit.

## Verification

Run the following inside backend. The ClickHouse integration test inserts uniquely identified fixture rows into a disposable database. Without the two variables that test skips.

```sh
go vet ./...
go test -race -cover ./...
go test -bench EventPage -benchmem ./internal/monitor
SENTINEL_TEST_CLICKHOUSE=http://127.0.0.1:8123 \
SENTINEL_TEST_PASSWORD_FILE="$PWD/../.local/pki/server/db.password" \
go test -count=1 -v ./migrations
```

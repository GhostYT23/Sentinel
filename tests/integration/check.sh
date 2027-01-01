#!/usr/bin/env bash
# Runs against an ephemeral, loopback-only database and fresh lab credentials.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
mkdir -p .local
work="$(mktemp -d "$PWD/.local/integration.XXXXXXXX")"
server=""
db=""
stop_server() {
  if [[ -n "$server" ]]; then
    kill -TERM "$server" 2>/dev/null || true
    wait "$server" || { cat "$work/server.log" >&2; return 1; }
    server=""
  fi
}
cleanup() {
  stop_server || true
  if [[ -n "$db" ]]; then docker stop "$db" >/dev/null; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
scripts/lab-keys.sh "$work/keys"
db="$(docker run --rm -d -p 127.0.0.1::8123 \
  -e CLICKHOUSE_USER=sentinel -e CLICKHOUSE_PASSWORD_FILE=/run/secrets/db.password \
  --mount "type=bind,source=$work/keys/server/db.password,target=/run/secrets/db.password,readonly" \
  clickhouse/clickhouse-server:25.8-alpine@sha256:87e0a5b72f5465b18eacca7c76850e7ff551c9795c50e451f5646299e5e24146)"
ch="http://$(docker port "$db" 8123/tcp)"
curl --retry 30 --retry-delay 1 --retry-all-errors --max-time 3 -fsS "$ch/ping"
start_server() {
  bin/sentinel -http 127.0.0.1:18443 -grpc 127.0.0.1:19444 -static frontend/dist \
    -clickhouse "$ch" -secrets "$work/keys/server" >"$work/server.log" 2>&1 &
  server=$!
  for _ in {1..60}; do
    kill -0 "$server" || { cat "$work/server.log" >&2; return 1; }
    if curl --cacert "$work/keys/ca.crt" -fs https://127.0.0.1:18443/api/health; then return; fi
    sleep 0.5
  done
  return 1
}
start_server
(
  cd agent
  export SENTINEL_AGENT=node-1 SENTINEL_HOST=lab.local SENTINEL_ENDPOINT=https://127.0.0.1:19444
  export SENTINEL_CA="$work/keys/agent/ca.crt" SENTINEL_CERT="$work/keys/agent/agent.crt" SENTINEL_KEY="$work/keys/agent/agent.key"
  cargo test --locked publish_fixture -- --ignored | tee "$work/fixture.log"
  grep -q '1 passed' "$work/fixture.log"
)
# Prove the journal can reconstruct evidence after process memory is lost.
stop_server
start_server
node tests/integration/dashboard.cjs "$work/keys/server" open
stop_server
start_server
node tests/integration/dashboard.cjs "$work/keys/server" acknowledged

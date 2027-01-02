#!/usr/bin/env bash
# Runs against an ephemeral, loopback-only database and fresh lab credentials.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
mkdir -p .local
work="$(mktemp -d "$PWD/.local/integration.XXXXXXXX")"
server=""
db=""
local_db=""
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
  if [[ -n "$local_db" ]]; then
    kill -TERM "$local_db" 2>/dev/null || true
    wait "$local_db" || cat "$work/clickhouse.log" >&2
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
scripts/lab-keys.sh "$work/keys"
if [[ -n "${CLICKHOUSE_BIN:-}" ]]; then
  # Native alternative for workers without a container runtime.
  [[ "$CLICKHOUSE_BIN" = /* && -x "$CLICKHOUSE_BIN" ]] || { echo "Expected absolute ClickHouse binary path" >&2; exit 1; }
  if curl --max-time 1 -s -o /dev/null http://127.0.0.1:18123/ping; then
    echo "Port 18123 is already in use" >&2
    exit 1
  fi
  hash=$(tr -d '\r\n' < "$work/keys/server/db.password" | sha256sum | cut -d' ' -f1)
  cat >"$work/config.xml" <<EOF
<clickhouse>
  <logger><level>warning</level><console>true</console></logger>
  <listen_host>127.0.0.1</listen_host><http_port>18123</http_port>
  <path>./data/</path><tmp_path>./tmp/</tmp_path>
  <profiles><default/></profiles>
  <users><sentinel><password_sha256_hex>$hash</password_sha256_hex>
    <networks><ip>127.0.0.1</ip></networks><profile>default</profile><quota>default</quota>
  </sentinel></users>
  <quotas><default/></quotas>
</clickhouse>
EOF
  (cd "$work" && exec "$CLICKHOUSE_BIN" server --config-file=config.xml) >"$work/clickhouse.log" 2>&1 &
  local_db=$!
  ch=http://127.0.0.1:18123
  for _ in {1..60}; do
    kill -0 "$local_db" || { cat "$work/clickhouse.log" >&2; exit 1; }
    if curl --max-time 1 -fs "$ch/ping"; then break; fi
    sleep 0.5
  done
else
  db="$(docker run --rm -d -p 127.0.0.1::8123 \
    -e CLICKHOUSE_USER=sentinel -e CLICKHOUSE_PASSWORD_FILE=/run/secrets/db.password \
    --mount "type=bind,source=$work/keys/server/db.password,target=/run/secrets/db.password,readonly" \
    clickhouse/clickhouse-server:25.8-alpine@sha256:87e0a5b72f5465b18eacca7c76850e7ff551c9795c50e451f5646299e5e24146)"
  ch="http://$(docker port "$db" 8123/tcp)"
fi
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
mode=fixture
if [[ -n "${KERNEL_IMAGE:-}" ]]; then
  mode=kernel
  args=()
  if [[ -n "${E1000_MODULE:-}" ]]; then args+=(--e1000-module "$E1000_MODULE"); fi
  python3 tests/kernel/guest.py "$KERNEL_IMAGE" agent/target/debug/sentinel-agent \
    --busybox "${BUSYBOX:-/usr/bin/busybox}" --agent-keys "$work/keys/agent" "${args[@]}"
else
  (
    cd agent
    export SENTINEL_AGENT=node-1 SENTINEL_HOST=lab.local SENTINEL_ENDPOINT=https://127.0.0.1:19444
    export SENTINEL_CA="$work/keys/agent/ca.crt" SENTINEL_CERT="$work/keys/agent/agent.crt" SENTINEL_KEY="$work/keys/agent/agent.key"
    cargo test --locked publish_fixture -- --ignored | tee "$work/fixture.log"
    grep -q '1 passed' "$work/fixture.log"
  )
fi
# Prove the journal can reconstruct evidence after process memory is lost.
stop_server
start_server
node tests/integration/dashboard.cjs "$work/keys/server" open "$mode"
stop_server
start_server
node tests/integration/dashboard.cjs "$work/keys/server" acknowledged "$mode"
stop_server
# Last, because these tests fill the journal with synthetic rows.
(
  cd backend
  SENTINEL_TEST_CLICKHOUSE="$ch" SENTINEL_TEST_PASSWORD_FILE="$work/keys/server/db.password" \
    go test -count=1 -v ./migrations
)

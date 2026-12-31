#!/bin/sh
set -eu
cd "$(dirname "$0")"
module=github.com/GhostYT23/Sentinel/backend
exec protoc -I../proto --go_out=. --go_opt=module="$module" \
  --go-grpc_out=. --go-grpc_opt=module="$module" ../proto/sentinel.proto

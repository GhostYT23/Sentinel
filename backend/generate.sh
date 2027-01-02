#!/bin/sh
set -eu
cd "$(dirname "$0")"
module=github.com/GhostYT23/Sentinel/backend
# The flag is needed by protoc 3.12 (Ubuntu 22.04) and ignored by newer ones.
exec protoc --experimental_allow_proto3_optional -I../proto --go_out=. --go_opt=module="$module" \
  --go-grpc_out=. --go-grpc_opt=module="$module" ../proto/sentinel.proto

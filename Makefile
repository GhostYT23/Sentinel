SHELL := /bin/sh
.DEFAULT_GOAL := demo
DEMO_PORT ?= 8090
LAB_PORT ?= 8443
INGEST_PORT ?= 9443
export DEMO_PORT LAB_PORT INGEST_PORT
TOOLS := $(CURDIR)/bin
export PATH := $(TOOLS):$(PATH)
.PHONY: tools generate backend web build agent test demo image docker-demo lab-keys lab lab-down

# Keep code generators local. Only install a pinned tool if missing.
tools: $(TOOLS)/protoc-gen-go $(TOOLS)/protoc-gen-go-grpc

$(TOOLS)/protoc-gen-go: Makefile
	GOBIN="$(TOOLS)" go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.11

$(TOOLS)/protoc-gen-go-grpc: Makefile
	GOBIN="$(TOOLS)" go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.1

generate: tools
	./backend/generate.sh

backend: generate
	cd backend && CGO_ENABLED=0 go build -mod=readonly -trimpath -o ../bin/sentinel ./cmd/sentinel

frontend/node_modules/.sentinel-installed: frontend/package.json frontend/package-lock.json
	cd frontend && npm ci
	touch $@

web: frontend/node_modules/.sentinel-installed
	cd frontend && npm run build

build: backend web

agent:
	cd agent && cargo build --locked --release

test: generate frontend/node_modules/.sentinel-installed
	cd backend && go vet ./... && go test -race -cover ./...
	cd agent && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked
	cd frontend && npm run lint && npm run typecheck && npm test

demo: build
	bin/sentinel -demo -static frontend/dist -http "127.0.0.1:$(DEMO_PORT)"

image: build
	docker build --tag sentinel:local .

docker-demo: image
	docker compose --profile demo up -d demo

# The parent is owner-only. Mounted files must also be readable by the
# container UID when the daemon remaps the host user's ID to container root.
lab-keys:
	@test -d .local/pki || ./scripts/lab-keys.sh
	install -d -m 0700 .local/runtime
	install -d -m 0755 .local/runtime/server
	cd .local/pki/server && install -m 0444 ca.crt server.crt server.key admin.token viewer.token db.password ../../runtime/server
	@set -eu; hash=$$(tr -d '\r\n' < .local/runtime/server/db.password | sha256sum | cut -d' ' -f1); \
	printf '%s\n' '<clickhouse><users><default remove="remove"/><sentinel>' \
		"<password_sha256_hex>$$hash</password_sha256_hex>" \
		'<networks><ip>::/0</ip></networks><profile>default</profile><quota>default</quota>' \
		'<grants><query>GRANT CREATE TABLE, SELECT, INSERT ON default.sentinel_v1</query></grants>' \
		'</sentinel></users></clickhouse>' > .local/runtime/users.xml.new; mv -f .local/runtime/users.xml.new .local/runtime/users.xml; \
	chmod 0444 .local/runtime/users.xml

lab: image lab-keys
	docker compose --profile lab up -d --force-recreate

lab-down:
	docker compose --profile lab down

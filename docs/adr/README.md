# Accepted design decisions

These decisions apply to the first Linux beta. Revisit them when the workload or deployment boundary changes.

## 001 · Tracepoints and scoped privileges

Periodic process and socket snapshots miss short-lived tasks. Kernel function probes expose unstable internals. Use sched and sock tracepoints with startup layout checks. Compile small C probes and load them through Aya. This trades an additional compiler for an explicit record ABI and avoids depending on BTF. The agent drops capabilities after attachment. Missing permissions stop startup. The sensor is never part of the Compose stack.

## 002 · Rust for host execution

A C daemon would avoid a language boundary but add manual lifetime management around maps, asynchronous sockets and buffers. Rust owns the map descriptors, validates plain data with bytemuck and isolates the Tokio file-descriptor registration safety contract. The runtime shares one thread and yields between ring batches. CPU-heavy enrichment would require a separate bounded worker pool.

## 003 · Go, gRPC and a single writer

Go provides typed gRPC services and HTTP routing in a single binary. Numbered Protobuf fields keep the Rust and Go boundary explicit. Unary batches give a clear retry and receipt unit at the cost of more requests at low event rates. A message broker or independent policy service would introduce another failure boundary before durable write semantics are established. The single writer simplifies ordered policy updates but constrains horizontal scaling.

## 004 · ClickHouse journal and limited projection

A transaction-oriented database would simplify point updates. ClickHouse suits append-heavy observations and compression. Save mutations as revisions in a MergeTree table, with a single insert containing evidence and detection snapshots. Apply the same mutation to bounded memory for the console. This limits query scope and requires restart hydration. Ingestion throughput in memory cannot predict durable throughput.

## 005 · Retention and disclosure

Omitting payload, argv, environment and full paths reduces the consequences of disclosure. Set expiration per telemetry row and filter by time during queries. ClickHouse merges perform physical removal asynchronously. Keep rule revisions across telemetry expiration. Changing policy does not retroactively erase data or backups.

## 006 · Sessions, same-origin delivery and simulation

Use certificate authentication for machines and short-lived HttpOnly sessions for users. Same-origin REST and SSE simplify browser permissions. Shared role tokens leave a gap in individual accountability, so a multi-user deployment needs an identity provider. The demo has an independent in-memory lifecycle with synthetic data. Its anonymous administration is suitable only on loopback.

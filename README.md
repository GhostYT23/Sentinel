# SENTINEL

Linux runtime observability for investigating which process initiated a TCP connection, what happened around it and which local policy matched.

![Sentinel overview showing simulated telemetry from five hosts](docs/assets/overview.png)

*The running console in demo mode. All data in both screenshots is simulated.*

## Investigate a connection

A worker contacts an address on a watch list. The network view identifies the host, process and endpoint. The detection preserves the triggering event and rule version. Open the surrounding timeline to distinguish a routine job from activity worth escalating, then acknowledge the observation without erasing its evidence.

- Observe process execution, process leader exit and outbound TCP attempts with Linux tracepoints, and learn whether each attempt was established or closed first.
- Inspect host inventory, sensor heartbeats, queue utilization and event loss.
- Pause the event timeline, search by endpoint and inspect recorded parent relationships.
- Explore grouped paths, select nodes and links, and filter by host, process or container.
- Configure destination, process and connection-burst rules. Operators can review evidence with a read-only role.

![Interactive network graph in the running Sentinel demo](docs/assets/topology.png)

## Try the demo

**Linux x86-64** · Download the console archive and matching checksum from [Releases](https://github.com/GhostYT23/Sentinel/releases). Run these commands from their download directory.

```sh
sha256sum -c sentinel-console-v0.1.0-beta.2-linux-amd64.sha256
tar -xzf sentinel-console-v0.1.0-beta.2-linux-amd64.tar.gz
cd sentinel-console-v0.1.0-beta.2-linux-amd64
./sentinel -demo -static web
```

**From source** · Install Go 1.26.12, Node.js 24 with npm, protoc 3.15 or newer, Make and Git. The first build needs registry access.

```sh
git clone https://github.com/GhostYT23/Sentinel.git
cd Sentinel
make demo
```

Open [127.0.0.1:8090](http://127.0.0.1:8090). In **Detections**, open **Restricted destination** on jobs-01. Review the worker's attempt to contact 203.0.113.42, inspect the timeline, acknowledge it and select the acknowledged status filter. In **Network topology**, search for worker and select a link.

The demo seeds one deterministic hour across five hosts and continues sending synthetic observations every two seconds. It grants anonymous administration over in-memory demo state. Keep it on loopback. It never opens the gRPC listener or connects to ClickHouse. Restart to reset the scenario. No kernel privileges are required.

## Architecture

```mermaid
flowchart LR
  K["Linux tracepoints"] --> R["BPF ring buffer"]
  R --> A["Rust · Aya"]
  A -->|Protobuf over mTLS| G["Go ingestion and policies"]
  G -->|Append| C[("ClickHouse")]
  C -->|Recover| P["Bounded read model"]
  G -->|After commit| P
  P -->|HTTPS and SSE| U["React console"]
```

Clang compiles small metadata probes. Aya loads them and Tokio dispatches bounded batches. One Go service authenticates multiple sensors, normalizes events, evaluates policies and journals evidence. The browser uses same-origin JSON queries and stream notifications. React, TypeScript, TanStack Query, Visx and React Flow power the interface.

[Design and failure handling](docs/architecture/README.md) · [Decision records](docs/adr/README.md) · [Protobuf](proto/sentinel.proto) · [OpenAPI](docs/openapi.yaml) · [Engineering interview guide](docs/engineering-guide.md)

## Monitor an authorized host

Read the [lab setup](docs/deployment.md) and [sensor requirements](docs/agent.md). Add Docker with Compose, OpenSSL, Rust 1.101.0 and Clang with a BPF backend. Run from the repository root on Linux x86-64.

```sh
make lab
curl --cacert .local/pki/ca.crt https://127.0.0.1:8443/api/health
make agent
```

The lab starts the HTTPS console at [127.0.0.1:8443](https://127.0.0.1:8443), the mTLS listener on 9443 and an internal ClickHouse instance. Configure browser trust and use a generated role token as described in the deployment guide. Start the sensor separately under a dedicated service identity following the [systemd example](docs/agent.md#local-setup). It requires tracefs access, CAP_BPF and CAP_PERFMON during attachment. The lab starts empty until a sensor connects. Stop it with `make lab-down`.

## Verification

| Command | What it exercises |
| --- | --- |
| `make build && make test` | Go vet and race tests, Rust formatting, Clippy and tests, frontend lint, types and Vitest |
| `npm --prefix frontend run e2e` | Eight browser workflows against a **fresh** running demo. Install Chromium with `cd frontend && npx playwright install chromium` first |
| `tests/integration/check.sh` | Test-only Rust producer → mTLS → Go → ClickHouse → restart → browser acknowledgment → restart → viewer. Requires a built console, Docker, Chromium and the Rust toolchain |
| [Guest test](docs/agent.md#reproduce-the-kernel-check) | Actual probes, parent and process attribution, TCP initiation, mTLS delivery and shutdown in isolated Linux |
| [Kernel to browser](docs/agent.md#kernel-to-browser-test) | Real eBPF events from a restricted guest through mTLS, ClickHouse, two service restarts and Chromium |
| [Benchmarks](benchmarks/README.md) | Reproduction commands, allocation profiles, latency samples and measurement limits |

The [verification ledger](docs/verification.md) records the tested kernel, database and browser paths. The [CI workflow](https://github.com/GhostYT23/Sentinel/actions/workflows/verify.yml) runs on pull requests and pushes to main.

## Security and limits

Use only on systems you are authorized to observe. Probes omit application payloads, arguments, environment variables and credentials. Process names and addresses still require protection. Each real sensor must match its certificate identity. The browser receives a short-lived session and server-enforced role. See the [threat model](docs/security/threat-model.md), [security review](docs/security/audit.md) and [security reporting instructions](SECURITY.md).

- Tested kernels are Debian 6.12.117 and the Ubuntu 5.15, 6.8 and 7.0 builds used in CI, all x86-64. Other compatible kernels require verification. There is no UDP capture.
- An outcome says whether the TCP handshake completed, not why it did not: the peer, a timeout or the application itself can close an attempt. It says nothing about the data exchanged or about intent. PID reuse, missing events and attachment time limit process reconstruction. Container IDs need cgroup v2 and very short-lived containers can stay unlabelled; other labels require a current operator mapping.
- One writer serves one trust domain. The console projects 50,000 recent events and 5,000 detections. The graph samples up to 500 attempts with at most 12 nodes per column. [Storage and retention](docs/backend.md) describe recovery and access to older rows.
- The queue is volatile. Long outages can cause loss. Sessions use shared role credentials. This beta has no multi-tenant isolation or high-availability failover.

## Roadmap

Expand native kernel validation, measure sustained journal throughput, add a durable sensor spool and introduce individual operator identities.

## License

[Custom MIT Non-Commercial License](LICENSE), identified as LicenseRef-MIT-NC. Commercial use requires prior written permission. This custom license is distinct from standard MIT and is not OSI-approved. Third-party components retain their own licenses.

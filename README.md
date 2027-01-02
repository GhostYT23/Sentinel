<div align="center">

<img src="frontend/public/mark.svg" alt="" width="72">

# Sentinel

**Linux runtime security and network observability**

See which process opened a connection, whether it succeeded and which rule it matched.

[![Verify](https://github.com/GhostYT23/Sentinel/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/GhostYT23/Sentinel/actions/workflows/verify.yml)
[![Release](https://img.shields.io/github/v/release/GhostYT23/Sentinel?include_prereleases&label=release&color=3b6fd4)](https://github.com/GhostYT23/Sentinel/releases)
![Linux 5.15+](https://img.shields.io/badge/Linux-5.15%2B%20x86--64-3b6fd4)
[![License](https://img.shields.io/badge/license-MIT--NC-3b6fd4)](LICENSE)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Monitor a host](#monitor-a-host) · [Documentation](#documentation) · [Limits](#security-and-limits)

</div>

![Sentinel overview with activity, network paths, recent detections and sensor health](docs/assets/overview.png)

<p align="center"><em>The console in demo mode. All data in these screenshots is simulated.</em></p>

## Features

- **Kernel-level visibility.** eBPF tracepoints record process starts, exits and outbound TCP attempts over IPv4 and IPv6.
- **Connection outcomes.** Each attempt shows whether it was established or closed first, linked to the process that started it.
- **Container context.** Container IDs come from cgroup v2, without access to a container runtime socket.
- **Detections with evidence.** Destination, process and connection-burst rules are versioned. Each detection keeps the event and the rule revision that raised it.
- **Interactive investigation.** Explore a live network graph, an event timeline and process relationships.
- **Least privilege by design.** The sensor drops its capabilities after attaching. Sensors authenticate with mTLS, and operators have admin or read-only roles.

![Details of a detection with its rule, rationale, investigation advice and triggering event](docs/assets/detection.png)

## Quick start

The demo needs no privileges, database or sensor. It replays simulated telemetry from five hosts.

**Linux x86-64.** Download the archive and its checksum from [Releases](https://github.com/GhostYT23/Sentinel/releases), then run:

```sh
sha256sum -c sentinel-console-v0.1.0-beta.2-linux-amd64.sha256
tar -xzf sentinel-console-v0.1.0-beta.2-linux-amd64.tar.gz
cd sentinel-console-v0.1.0-beta.2-linux-amd64
./sentinel -demo -static web
```

**From source.** With Go 1.26.12, Node.js 24, protoc 3.15 or newer, Make and Git:

```sh
git clone https://github.com/GhostYT23/Sentinel.git
cd Sentinel
make demo
```

Open [127.0.0.1:8090](http://127.0.0.1:8090) and try a short investigation:

1. In **Detections**, open **Restricted destination** on jobs-01.
2. Check which process contacted 203.0.113.42 and how the attempt ended.
3. Acknowledge the detection, then find it again with the status filter.
4. In **Network topology**, search for `worker` and select a link.

The demo grants anonymous administration over in-memory data, so keep it on loopback. Restart it to reset the scenario.

## How it works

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

| Component | Role | Built with |
| --- | --- | --- |
| [Sensor](agent) | Loads the probes, labels events and delivers bounded batches | C, Rust, Aya, Tokio, Tonic |
| [Server](backend) | Authenticates sensors, evaluates rules, stores evidence and serves the API | Go, gRPC, ClickHouse |
| [Console](frontend) | Live investigation in the browser | React, TypeScript, TanStack Query, React Flow, Visx |

![Network graph linking hosts, processes and TCP destinations](docs/assets/topology.png)

## Monitor a host

Use Sentinel only on systems you are authorized to observe. The local lab also needs Docker with Compose, OpenSSL, Rust 1.101.0 and Clang with a BPF backend.

```sh
make lab
curl --cacert .local/pki/ca.crt https://127.0.0.1:8443/api/health
make agent
```

The lab starts the console at [127.0.0.1:8443](https://127.0.0.1:8443), the sensor listener on port 9443 and an internal ClickHouse. It stays empty until a sensor connects. Follow the [deployment guide](docs/deployment.md) to trust the certificate and sign in, then the [sensor guide](docs/agent.md#local-setup) to run the sensor under its own service identity. Stop the lab with `make lab-down`.

## Testing

Every pull request runs these checks in [CI](https://github.com/GhostYT23/Sentinel/actions/workflows/verify.yml):

| Check | What it covers |
| --- | --- |
| `make build && make test` | Go vet and race tests, Clippy and Rust tests, frontend lint, types and unit tests |
| `npm --prefix frontend run e2e` | Browser workflows against a fresh running demo |
| `tests/integration/check.sh` | Sensor transport, server, ClickHouse, restarts and browser, end to end |
| [`tests/kernel/native.py`](docs/agent.md#run-the-sensor-on-the-host-kernel) | The real sensor on the kernels of Ubuntu 22.04 and 24.04 runners |
| [Linux 5.15 guest](docs/agent.md#reproduce-the-kernel-check) | The real sensor on the oldest supported kernel, in a virtual machine |

The [verification ledger](docs/verification.md) records what was tested, on which kernel, and what was not. [Benchmarks](benchmarks/README.md) include the commands to reproduce them.

## Security and limits

Probes never collect payloads, arguments, environment variables or credentials. Process names and addresses still need protection. Read the [threat model](docs/security/threat-model.md) and the [security review](docs/security/audit.md). Report vulnerabilities through the [security policy](SECURITY.md).

This is a beta:

- **Kernels.** Tested on Debian 6.12 and Ubuntu 5.15, 6.8 and 7.0, all x86-64. UDP is not captured.
- **Outcomes.** An outcome says whether the TCP handshake completed, not why it did not, and nothing about the data exchanged.
- **Attribution.** PID reuse, lost events and processes started before the sensor limit process history. Very short-lived containers can stay unlabelled.
- **Scale.** One server handles one trust domain. The console shows the latest 50,000 events and 5,000 detections, and the graph samples 500 attempts. [Older rows](docs/backend.md) stay in ClickHouse.
- **Durability.** The sensor queue is in memory, so a long outage can lose events.
- **Accounts.** Operators share one credential per role.

Next steps are a durable sensor queue, individual operator accounts and measurements of sustained load.

## Documentation

| Guide | Contents |
| --- | --- |
| [Deployment](docs/deployment.md) | Local lab, certificates, sign-in and recovery |
| [Sensor](docs/agent.md) | Requirements, supported kernels, setup and kernel tests |
| [Server](docs/backend.md) | Configuration, storage and retention |
| [Architecture](docs/architecture/README.md) | Design, boundaries and failure handling |
| [Engineering guide](docs/engineering-guide.md) | One event from kernel to browser, and the main design questions |
| [Decision records](docs/adr/README.md) | Why the project is built this way |
| [OpenAPI](docs/openapi.yaml) · [Protobuf](proto/sentinel.proto) | Console API and sensor protocol |
| [Changelog](CHANGELOG.md) | Changes in each release |

See [CONTRIBUTING.md](CONTRIBUTING.md) to set up a development environment.

## License

[MIT Non-Commercial](LICENSE). Commercial use requires prior written permission. This custom license is not OSI-approved and differs from standard MIT. Third-party components keep their own licenses.

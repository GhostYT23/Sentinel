# Verification ledger · 0.1.0-beta.1

The sensor and the durable pipeline were tested separately. The [Actions history](https://github.com/GhostYT23/Sentinel/actions/workflows/verify.yml?query=branch%3Amain) records results per revision. Check the tagged commit before installing.

| Area | Evidence | Assessment |
| --- | --- | --- |
| Repository | Owner GhostYT23, public Sentinel repository, default main. Matched the custom MIT-NC license used in Forma and TrentoMove | Verified |
| Contract and builds | make build, generated Go and Rust bindings, strict TypeScript and Vite. CI additionally builds the optimized sensor and image | Verified |
| Kernel | Debian 6.12.117 guest. Three separate wget PIDs, each linked to its creator, an exec, a loopback TCP SYN_SENT and an exit. SIGTERM drained the queue. Final counters 239 observed, 239 transmitted, zero dropped | Verified on one guest |
| Agent | cargo fmt, Clippy, ten unprivileged tests and host preflight rejection without capabilities. The separate integration suite runs the test-only mTLS producer | Verified |
| Data and rules | Deterministic replay of 2,060 events, three policy types and nine detections. ClickHouse write, revision and reload. Go vet, race and rollback tests | Verified |
| Browser | Four Vitest tests. Seven original Playwright cases cover desktop, mobile, graph, filters, evidence, acknowledgment, rule versions, errors, text safety and reconnection. An eighth regression checks rapid filtering and pause | Original suite and focused regression passed |
| Storage to UI | Rust fixture through TLS, storage, server restart and Chromium admin acknowledgment. Second restart restored the acknowledgment for a viewer | Verified |
| Infrastructure | Compose validation, loopback demo and isolated lab, privileged writes and restart. [Hosted run 53191691274](https://github.com/GhostYT23/Sentinel/actions/runs/53191691274) passed all four jobs including image and Go dependency scans | Verified for that revision |
| Performance | [Workloads and results](../benchmarks/README.md) for saturated ingestion, local HTTP, browser and guest measurements | Limited to stated workloads |
| Independent review | [Audit](security/audit.md) and readiness regression. A separate dependency upgrade cleared the hosted scanner findings | Reviewed and remediated |
| Release | Use scripts/package-console.sh from a clean Linux checkout. Validate the archive checksum, extract, start on loopback and run browser tests with BASE_URL set to that instance | Beta only |

## Explicit limits

- The Cloud host lacked CAP_BPF, CAP_PERFMON and tracefs event access. The guest loaded real probes and delivered to a test gRPC receiver. A separate Rust test producer exercised the actual Go service and database. A single native kernel-to-ClickHouse-to-browser deployment was not tested.
- No validation on other kernels, multi-node production load, automatic container discovery, UDP, sustained retention growth, backup restoration or individual user attribution. Rootless Docker in the test environment did not enforce cgroup limits.
- A public demo was deliberately omitted. The local demo permits simulated writes. The repository and downloadable local console provide the evaluation path.
- The beta does not establish a performance SLA, operational certification or a stable API.

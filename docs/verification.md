# Verification ledger

## 0.1.0-beta.3

This release changes the server and the console. The sensor source is the same as in 0.1.0-beta.2, so the kernel results below still describe it, and CI repeats them on every change.

The browser suite grew to 16 cases against a fresh demo. Seven new ones cover the detection timeline, unsaved rule edits, keyboard use of the topology, filters across time ranges, the overview layout, linked counts and detection search. The storage test passed with ClickHouse, the Rust producer and two server restarts. All browser checks use Chromium.

## 0.1.0-beta.2

Collected on the commits leading to that release. The sections below it describe the earlier beta.

The [kernel-to-browser harness](agent.md#kernel-to-browser-test) passed with Debian Linux 6.12.117 in QEMU TCG, the actual Rust sensor, Go, a standalone ClickHouse 25.8.33.6 instance and Chromium. A local connection refusal triggered the destination policy. One run recorded 21 events, all transmitted with zero dropped. PID 160 linked the wget exec, TCP attempt and exit. After Go restarted, the browser checked the counters and administrator acknowledgment. After a second restart, a viewer saw the persisted decision. The same run, now including the outcome of the attempt, passed with Ubuntu Linux 5.15.0-217-generic and ClickHouse 25.8 in a container. This validates the guest path on two kernels. Native host overhead and systemd remain untested.

The [host kernel test](agent.md#run-the-sensor-on-the-host-kernel) runs in CI on real runner kernels. It [passed on 6.8.0-1077-azure and 7.0.0-1020-azure](https://github.com/GhostYT23/Sentinel/actions/runs/53221863062) with only CAP_BPF and CAP_PERFMON. Each of three clients was linked to one exec, one TCP attempt and one exit, with zero dropped records. A [later run](https://github.com/GhostYT23/Sentinel/actions/runs/53223249543) also matched a real Docker container on 6.8.0-1077-azure and 7.0.0-1018-aws, accounted for all 60,001 records of an overflowing ring, and passed the guest test on 5.15.0-217-generic.

## Tagged 0.1.0-beta.1

At release time the sensor and durable pipeline were tested separately. The [Actions history](https://github.com/GhostYT23/Sentinel/actions/workflows/verify.yml?query=branch%3Amain) records results per revision. Check the tagged commit before installing.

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
| Security review | [Audit](security/audit.md) and readiness regression. A separate dependency upgrade cleared the hosted scanner findings | Reviewed and remediated |
| Release | Use scripts/package-console.sh from a clean Linux checkout. Validate the archive checksum, extract, start on loopback and run browser tests with BASE_URL set to that instance | Beta only |

## Explicit limits

- The build host lacked CAP_BPF, CAP_PERFMON and tracefs event access. The guest loaded real probes and delivered to a test gRPC receiver. A separate Rust test producer exercised the actual Go service and database. A single native kernel-to-ClickHouse-to-browser deployment was not tested.
- The tagged beta had no validation on other kernels, multi-node production load, automatic container discovery, UDP, sustained retention growth, backup restoration or individual user attribution. Rootless Docker in the test environment did not enforce cgroup limits.
- A public demo was deliberately omitted. The local demo permits simulated writes. The repository and downloadable local console provide the evaluation path.
- The beta does not establish a performance SLA, operational certification or a stable API.

# Engineering guide

This guide follows one observation from the kernel to the browser, then explains the main design questions.

A worker contacted 203.0.113.42. What did we observe, why did a rule fire and what could we have missed? In a fresh demo, open Detections, select Restricted destination and compare its evidence with the host timeline. The demo supplies synthetic events. For actual kernel evidence, walk through the [guest test](agent.md#reproduce-the-kernel-check).

## Trace one real observation

1. **Attachment.** [platform.rs](../agent/src/platform.rs) reads the release, capability masks and tracefs event descriptions. It checks every socket offset the probe uses and selects one of two fork layouts. [capture.rs](../agent/src/capture.rs) loads the embedded ELF with Aya and attaches programs to four tracepoints. The kernel verifier checks each loaded program. A successful preflight alone does not establish that the kernel will accept it.
2. **Attribution.** In [events.c](../agent/ebpf/events.c), on_state checks TCP. At SYN_SENT it reads the current task and saves the record in an LRU map keyed by socket address. At ESTABLISHED or CLOSE it emits that saved record as the outcome. The upper half of the current PID/TGID helper result is the process ID. The lower half is a thread ID. on_fork remembers the creating process in an LRU map keyed by child thread ID. emit looks up the leader for exec, TCP and exit. on_exit removes the thread entry after reporting leader exit. A creator and a current parent can differ.
3. **Transport out of the kernel.** A fixed 88-byte record includes boot time, attempt time, cgroup, IDs, 16 bytes of comm, addresses, ports, family and kind. The ring helper copies it to a shared 4 MiB ring. A failed submission increments a counter in a separate map, which Rust reads through a read-only mapping because map syscalls need capabilities the sensor no longer has. Rust waits on the map descriptor with Tokio and drains up to 256 records per turn so dispatch can run. The unsafe registration requires the descriptor to stay valid. The owned map satisfies that lifetime.
4. **Normalization.** [event.rs](../agent/src/event.rs) checks size and timestamps, sanitizes comm, resolves the cgroup to an operator label or container ID and converts raw IP bytes. Event time approximates wall time by subtracting record age on CLOCK_BOOTTIME from current CLOCK_REALTIME. Time corrections can move observations relative to one another. Each event receives a UUID, except a TCP attempt, whose ID combines a per-run session, the attempt time and the PID. An outcome can name its attempt from the record alone.
5. **Delivery.** [dispatch.rs](../agent/src/dispatch.rs) uses a bounded channel and a single in-flight unary Publish. The same [schema](../proto/sentinel.proto) generates Prost/Tonic bindings and Go stubs. The client retries transient errors with stable IDs. The queue is volatile. If the kernel can emit events faster than the backend can commit, the sensor must eventually drop new records.
6. **Admission and commit.** [ingest.go](../backend/internal/server/ingest.go) checks certificate identity and admits at most eight calls. [state.go](../backend/internal/monitor/state.go) normalizes, takes the writer slot, deduplicates IDs, advances tentative process windows and builds a change. [store.go](../backend/migrations/store.go) appends it to ClickHouse. Readers see the updated projection only after success. An ambiguous timeout can leave duplicate physical rows. The design provides bounded deduplication, without exactly-once delivery.
7. **Investigation.** [rules.go](../backend/internal/monitor/rules.go) compares normalized IPs, case-sensitive process names and sliding-window thresholds. Each detection includes the event and the actual rule revision. The server sends an SSE refresh hint. [api.ts](../frontend/src/api.ts) coalesces invalidations. [graph.ts](../frontend/src/graph.ts) groups events by host, process identity and endpoint. Edge counts describe the selected subset.
8. **Review.** [security.go](../backend/internal/server/security.go) exchanges a role token for a random session cookie. The browser never receives agent credentials. Admin-only acknowledgment appends a new detection revision. Reload selects the latest revision, preserving the original evidence. A reviewer can still see the historical reason after the rule changes.

## Design questions

**How does Sentinel distinguish a failed connection from an established session?**  
One SYN_SENT is not enough. The probe saves the attempt under its socket address and waits for the next ESTABLISHED or CLOSE of that socket. A refused or timed-out connection closes from a softirq, where the current task is whatever was running, so the outcome reuses the saved identity. The kernel test proves it with a listener whose queue is full: a timer closes the attempt seconds later and the PID must still match. The map is an LRU, so attempts that never settle cannot fill it. CLOSE does not say who gave up.

**Why can an event show a missing parent or container?**  
The fork might predate attachment, the LRU entry could have been evicted or the event may carry no creator. A container ID needs a cgroup v2 directory seen by a rate-limited scan, and the operator mapping is a trusted snapshot keyed by cgroup ID. Empty strings and absent optional fields retain uncertainty. Updating cgroup labels without tracking reuse could misidentify a workload.

**Is loss equal to observed minus transmitted?**  
No. That difference includes queued and in-flight work. Check explicit dropped counters, pending delivery, uptime and the shutdown result. A heartbeat can be stale during an outage. A crash can lose state that was never reported. A rigorous loss experiment needs a known workload and independent expected counts.

**What happens if ClickHouse commits but the receipt disappears?**  
The agent retries with the same IDs. The live projection skips recent keys. Startup reads the newest revision per key. A repeat outside the in-memory horizon can trigger new work. A guarantee spanning a longer period would need durable request keys or a durable log with explicit consumer offsets.

**Why does the burst window use observation order?**  
The engine retains at most 500 times per agent and PID, matching the largest supported threshold. It ignores arrivals older than the newest sample for burst counting. Lifecycle records reset the window. Out-of-order delivery can undercount. An event-time design would require a lateness policy, additional memory and delayed decisions.

**How did profiling change the code?**  
The saturated benchmark exposed copying of process windows on every batch. The optimized path reuses append capacity beyond the committed length. The single-writer guarantee and append-only behavior are essential. The regression test forces an append failure and verifies that a later retry sees the original state. See [measurements](../benchmarks/README.md).

**What protects an operator viewing a hostile process name?**  
The agent bounds and normalizes task names. The backend validates even authenticated telemetry. React renders text, never raw telemetry HTML. CSP restricts scripts, and a browser test checks literal markup. A session authorizes actions on the backend, independently of whether a control is visible.

**What would change at ten times the workload?**  
Measure durable write latency, merge pressure, ring losses and recovery time first. Batch small inserts across agents if journal pressure dominates. Partition by stable agent identity if serialization dominates. Move cold queries to a budgeted historical read path. Retain one owner for each ordering boundary and test replay under partial failures before introducing replicas.

**What do the tests not show?**  
No complete host inventory, malware verdict, packet capture, proof of data exchanged, indefinite history, tenant isolation or native overhead estimate follows from these tests. The [integrated test](agent.md#kernel-to-browser-test) follows one guest process through the real sensor, storage and browser. The guest uses software emulation.

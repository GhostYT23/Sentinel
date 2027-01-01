# Measurements and reproduction

Single shared Linux worker, x86-64 Intel Xeon Platinum 8573C, kernel 6.18.64, two CPUs of cgroup quota and 8 GiB memory. Go 1.26.12 with GOMAXPROCS=2, Node 24.22.3, Rust 1.101.0, Clang 19.1.7. Other builds and browser tests used the same worker. These are engineering samples with visible scheduling noise. None establishes a production capacity or service objective.

## In-memory ingestion

After `make generate`, run in backend:

```sh
GOMAXPROCS=2 go test -run='^$' -bench=BenchmarkPublish -benchtime=2s -count=3 ./internal/demo
go test -run='^$' -bench=BenchmarkPublish -benchtime=3s -memprofile=alloc.out -cpuprofile=cpu.out -o /tmp/sentinel-perf.test ./internal/demo
go tool pprof -top -alloc_space alloc.out
```

The benchmark preloads 512 batches of 128 TCP events from 128 PIDs. It then cycles through them with a fixed timestamp and full burst windows. IDs recur only after eviction from the 50,000-event ring. This exercises normalization, the three default rules, per-process windows and projection updates. It excludes data generation, network, ClickHouse, browser and most alert creation costs.

| Revision | Events/s, three runs | Bytes per batch | Allocations per batch |
| --- | --- | --- | --- |
| 221f030 | 76,037 · 78,669 · 46,895 | 679,072–679,614 | 668 |
| 8db0b94 | 103,525 · 155,202 · 143,608 | 99,195–100,113 | 532 |

The allocation profile attributed 84.8% of sampled allocated bytes directly to State.Publish. Inspection showed 128 copies of up to 500 timestamps and repeated growth of a normalized slice. The optimized path compacts accepted events in place and appends beyond the committed slice length. TestFailedPublishPreservesWindow exercises failed storage and retry. Allocation reduction is clearer than timing on this worker.

## Query latency

Run `make demo` in one terminal and `python3 benchmarks/query.py` from the repository root in another. The script refuses a real session. Measurements started with 2,055 events in the selected window and ongoing replay. Each resource received ten warmups and 100 serial requests on one HTTP connection. Timings include response-body reads and exclude JSON parsing. The elapsed column covers the measured loop including parsing. Percentiles use nearest rank.

| Resource | Elapsed (s) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| metrics | 0.182 | 0.559 | 4.068 | 24.640 |
| events, 50 rows | 0.252 | 1.198 | 10.046 | 12.197 |
| connections, 100 rows | 1.856 | 6.538 | 69.416 | 77.404 |
| detections | 0.267 | 1.210 | 6.855 | 19.146 |

## Browser

Run `cd frontend && npx playwright install chromium && node tests/benchmark.ts` against a fresh demo. Set CHROMIUM_PATH to use a system binary. Headless Chromium 156.0.8078.79 at 1440 × 960 navigated once for warmup and 20 measured times per route. The timer ends two frames after key elements and fonts become available. About 2,025 demo records were present. The topology reads at most 500 connection events. Total elapsed time was 65.893 seconds. The p99 here is the observed maximum.

| Route | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: |
| Overview | 726 | 1,628 | 2,056 |
| Topology | 1,764 | 3,771 | 4,626 |

## Sensor smoke workload

Follow the [QEMU recipe](../docs/agent.md#reproduce-the-kernel-check) with a debug sensor built with CARGO_PROFILE_DEV_DEBUG=0. The guest used Debian Linux 6.12.117, QEMU 10.0.13 TCG, two virtual CPUs, 768 MiB RAM, BusyBox and a local mTLS receiver. The 4 MiB ring and 4,096-event user queue used defaults. The script times 100 serial executions of /bin/true before and after attachment using guest uptime. It also checks creator PID, exec, TCP and exit for three loopback wget attempts.

One run measured 16.19 seconds before attachment and 19.14 seconds after. The agent accumulated 1,487 guest CPU ticks over the second series and one extra second of drain time. Post-workload RSS and high-water RSS were both 19,700 KiB. At shutdown the dispatcher reported 239 observed, 239 transmitted, zero dropped and zero queued over 42 seconds of uptime. This includes setup and measurement processes. An initial RPC deadline expired, then delivery recovered. CapEff was zero after attachment.

The emulated debug result is sensitive to guest scheduling and host contention. It cannot estimate a native host overhead percentage. No throughput claim is made for durable ingestion, database growth or kernel-to-browser tail latency. Those need repeated native measurements with externally counted events and controlled storage.

## First page at full capacity

Run `go test ./internal/monitor -run TestEventPageMatchesFullSort -bench BenchmarkEventPage -benchmem -count 3` from backend. For the original revision, omit the regression test or use `-run '^$'`. This measures a 100-row page from 50,000 in-memory events, excluding HTTP, serialization and storage.

| Selection | Milliseconds per call, three runs | Allocated bytes per call |
| --- | --- | --- |
| Full sort at 13ac5d2 | 31.71 · 36.83 · 31.46 | 1,224,736–1,224,739 |
| Bounded heap | 7.69 · 13.43 · 7.81 | 23,200 |

Both versions scan all matching keys to report an exact total. For pages ending within the first 1,024 results the heap retains only the best offset plus limit entries. Deeper pages still use a full sort. The regression compares both directions and checks ties, empty pages and the fallback against a complete sort. Timing varied with concurrent work on the shared runner. Allocated bytes fell by about 98.1% for this workload.

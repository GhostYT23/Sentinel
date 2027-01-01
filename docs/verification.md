# Verification ledger

Each row names the evidence required for acceptance. The kernel test and the full storage test use separate, isolated environments.

| Area | Evidence | State |
| --- | --- | --- |
| Ownership and license | Verified GhostYT23/Sentinel main and matched the custom license in Forma and TrentoMove byte for byte | Verified |
| Contract and builds | Protobuf generation, Go and Rust builds, strict TypeScript and Vite | Built |
| Kernel | Debian 6.12.117 guest, actual exec, TCP SYN_SENT and exit for three wget PIDs, 17 delivered observations, clean SIGTERM | Verified on one guest |
| Agent | cargo test, Clippy, host preflight failure without capabilities | Verified locally |
| Data and rules | Deterministic replay of 2,060 events, three policy types and nine detections. ClickHouse write, revision and reload | Verified locally |
| Browser | Desktop, mobile and failure modes | In progress |
| Real pipeline | Rust fixture through TLS, storage, server restart and browser | In progress |
| Infrastructure | Compose validation, container restrictions, CI and dependency checks | In progress |
| Performance | Monitor microbenchmark, query latency and guest workload | In progress |
| Security | Independent source and runtime review, fixes and regression checks | Pending integration |
| Release | Final documentation, clean Git state, remote and CI | Pending verification |

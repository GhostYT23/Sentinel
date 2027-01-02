# Changelog

## Unreleased

- Fix the server failing to restart once its journal grew past roughly 300,000 events. The restart queries sorted every stored payload and exceeded their memory budget. No data was lost and the journal needs no change. The beta is affected.
- Report whether each TCP attempt was established or closed first, from the kernel to the console. The API adds `outcome` to connections and detections, `attempt` to outcome events, a `failed` metric and per-bucket `processes`. Upgrade servers before sensors, because an older server rejects batches that contain outcomes.
- Log rejected sign-ins with the remote address and rejected sensors with their verified certificate name.
- Fix the sensor exiting right after startup on Linux 5.15 to 5.18 when unprivileged BPF is disabled, a common distribution default. It read its loss counter through a call that those kernels refuse once capabilities are dropped. The beta is affected.
- Run the real sensor against the host kernel, locally with `tests/kernel/native.py` and in CI on Ubuntu 22.04 and 24.04 runners. CI also boots Linux 5.15, the oldest supported kernel, in QEMU.
- The sensor labels events with container IDs resolved from cgroup v2, without a runtime socket. An operator cgroup mapping takes precedence.

## 0.1.0-beta.1

First public beta for controlled Linux environments and local evaluation.

### Included

- Rust and Aya sensor with embedded eBPF tracepoints for exec, leader exit, creator tracking and outbound IPv4/IPv6 TCP attempts. Optional static cgroup labels, drop counters, bounded buffering and mTLS delivery.
- Go ingestion and HTTPS console service with versioned Protobuf, ClickHouse journal, configurable retention, bounded read model, live refresh and viewer/admin permissions.
- Versioned process, destination and connection-burst rules. Evidence remains available after acknowledgment and rule edits.
- React console with overview, network topology, event history, process relationships, investigations, rules and sensor inventory. A separate local demo replays synthetic telemetry.

### Verification and fixes

- Real Linux guest check with authenticated event receipt and clean shutdown. Separate Rust test producer, ClickHouse recovery and browser role checks.
- Bound public readiness probes to two concurrent storage calls. Upgraded golang.org/x/net to v0.64.0 after dependency alerts. See the [security review](docs/security/audit.md).
- Reduced saturated-window allocation and page sorting costs. Corrected topology contrast, stream reconnection and timing of event pause during filtering.

### Compatibility

The console archive targets Linux x86-64. The sensor is built from source. Kernel testing covered Debian 6.12.117 in an isolated guest. The projection is bounded, sensor queues are volatile and operators share one trust domain. Review [deployment](docs/deployment.md), [known limitations](README.md#security-and-limits) and [measurements](benchmarks/README.md) before use.

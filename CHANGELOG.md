# Changelog

## 0.1.0-beta.3

Update the server only. The sensor is unchanged, a 0.1.0-beta.2 sensor keeps working and the journal needs no change.

### Added

- Filter events by connection outcome, and search or filter detections by host. The `outcome` parameter selects attempts in `/events`, `/connections` and `/detections`.
- The overview shows how many detections are still open. That number and the attempts not established link to their records.
- A button clears all filters of a page.

### Changed

- The container filter matches the start of an ID or label in any case. It required the exact text.
- Rules are listed by name.
- When the server cannot be reached, the console says so and gives the time of the data still on screen.

### Fixed

- The timeline of a detection could miss the event that triggered it. It now shows up to 20 host events on each side and marks the trigger.
- Long rule texts accept line breaks, which the server used to reject. Rule errors name the field to correct, and a new rule with a used ID is no longer reported as an outdated version.
- Unsaved rule edits ask for confirmation before the drawer closes. Releasing a text selection outside the drawer no longer closes it.
- A new time range keeps the filters of the page.
- Search matches an address with its port, as the console displays it.
- Topology nodes and links open with Enter and Space. Closing a drawer returns the focus to the control that opened it.
- Agents keep their place in the list. The API sorts `/agents` and `/hosts` by host instead of the latest heartbeat.
- The topology preview no longer spills out of its panel on large and narrow screens.

## 0.1.0-beta.2

Upgrade servers before sensors. A 0.1.0-beta.1 server rejects batches that contain connection outcomes. The journal needs no change.

### Fixed

- The sensor exited right after startup on Linux 5.15 to 5.18 when unprivileged BPF is disabled, a common distribution default. It read its loss counter through a call that those kernels refuse once capabilities are dropped.
- The server failed to restart once its journal grew past roughly 300,000 events. The restart queries sorted every stored payload and exceeded their memory budget. No data was lost.

### Added

- The outcome of each TCP attempt, established or closed first, from the kernel to the console. The API adds `outcome` to connections and detections, `attempt` to outcome events, a `failed` metric and per-bucket `processes`.
- Container IDs resolved from cgroup v2, without a runtime socket. An operator cgroup mapping takes precedence.
- Log lines for rejected sign-ins, with the remote address, and for rejected sensors, with their verified certificate name.

### Verification

- CI runs the real sensor on the kernels of Ubuntu 22.04 and 24.04 runners and boots Linux 5.15, the oldest supported kernel, in QEMU. `tests/kernel/native.py` runs the same checks locally.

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

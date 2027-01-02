# Linux sensor

The sensor loads four tracepoints using Aya. Clang emits a little-endian eBPF object from [events.c](../agent/ebpf/events.c). Cargo embeds it with the Rust program. This keeps the probe ABI small and avoids a separate nightly Rust toolchain. The object declares its actual custom license and uses no GPL-only helpers.

| Environment | Support |
| --- | --- |
| Debian x86-64 6.12.117, tracefs and BPF enabled | Tested in a disposable QEMU guest |
| Ubuntu x86-64 5.15.0-217-generic | Tested in a disposable QEMU guest. Releases up to 0.1.0-beta.1 exit on kernels before 5.19 if unprivileged BPF is disabled |
| Ubuntu 24.04 hosted runner, kernel 7.0.0-1020-azure, and Ubuntu 22.04 hosted runner, kernel 6.8.0-1077-azure | [Host kernel test passed in CI](https://github.com/GhostYT23/Sentinel/actions/runs/53221863062). Runner kernels change, so each run prints its own |
| Other x86-64 Linux 5.15+ kernels | Candidates subject to tracepoint layout checks, verifier and local security policy |
| Missing tracefs, capabilities or compatible field offsets | Fails startup with diagnostics |
| Linux before 5.15, other architectures and non-Linux hosts | Unsupported |

BTF is unnecessary because the probes read checked tracepoint fields and helper results, with no kernel structure traversal. The loader checks effective CAP_BPF and CAP_PERFMON and accepts a legacy CAP_SYS_ADMIN environment. Grant only the first two capabilities. Kernel lockdown, LSM policy and memory budgets can still deny attachment. The guest runs in isolation with no virtual NIC. Running the dashboard on a container host does not grant the sensor access to that kernel.

## Local setup

Install a stable Rust toolchain supporting edition 2024, Clang with the BPF target, and protoc 3.12 or newer. From the repository root run `make agent`. Run the resulting file under a dedicated service identity on an authorized host. Its preflight command is `agent/target/release/sentinel-agent --check`. The service needs read access to tracefs directory entries and the id and format files for sched_process_fork, sched_process_exec, sched_process_exit under sched and inet_sock_set_state under sock. Restrict grants to these paths. The actual run loads and attaches the programs, sets no_new_privs and clears effective, permitted and inheritable capabilities before establishing network connections.

Start the [local TLS stack](deployment.md) first. Install only the contents of .local/pki/agent in the sensor's private credential directory. Never provision the signing key or dashboard credentials to the sensor. For example, a systemd unit can use these settings after installing the binary and provisioning the sentinel account. Adjust the paths for your distribution.

```ini
[Unit]
Description=Sentinel host sensor
After=network.target

[Service]
User=sentinel
Group=sentinel
ExecStart=/usr/local/libexec/sentinel-agent
AmbientCapabilities=CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Environment=SENTINEL_AGENT=node-1 SENTINEL_HOST=lab.local
Environment=SENTINEL_ENDPOINT=https://127.0.0.1:9443
Environment=SENTINEL_CA=/etc/sentinel/ca.crt
Environment=SENTINEL_CERT=/etc/sentinel/agent.crt
Environment=SENTINEL_KEY=/etc/sentinel/agent.key
Restart=on-failure
RestartSec=10
TimeoutStopSec=15
```

Use a regular agent key owned by the service user with mode 0600 or 0400. Use a certificate issued for the exact identity and host. On another host replace the endpoint and issue a matching server certificate. The systemd example requires site-specific tracefs permissions and has not been tested under systemd. For rotation, provision the new files, restart and verify fresh heartbeats. Revoke a compromised issuing CA at the server and restart existing sessions.

## Observations

| Event | Always collected | Conditional or absent |
| --- | --- | --- |
| exec | Leader PID, task comm, boot-relative event time converted to UTC | Creating TGID as ppid if retained in the fork map. Container ID or operator label if the cgroup resolves |
| exit | Leader PID and final comm | Creating TGID if retained. Container as for exec. Leader exit can precede the last thread. No exit code |
| connect | Initiating TGID, comm, TCP, SYN_SENT, IPv4 or IPv6 destination and port | Creating TGID if retained. Source IP and port if assigned. Container as for exec |
| outcome | The attempt it settles, with the process, creator, cgroup and destination saved at SYN_SENT, and ESTABLISHED or CLOSE | Source port if assigned. Absent if the attempt predates attachment or was evicted |
| fork | Creator and child IDs retained internally | No standalone fork from this sensor. The wire type also supports explicit producers |

The kernel passes fixed 88-byte records through a 4 MiB ring. The creator map has 65,536 LRU entries and the map of unsettled attempts 16,384. An exec that predates attachment is invisible. Creator attribution may differ from the current parent after adoption. A task name is mutable, limited to 15 bytes and normalized to printable characters. A later state change can run in softirq context on top of an unrelated task, so an outcome never reads the current process. Attempts are matched by kernel socket address, which stays in the kernel. CLOSE means closed before established: refused, timed out or abandoned by the application. UDP, command lines, environment, paths and payloads are omitted.

Container IDs come from cgroup v2 only. The cgroup ID recorded by the kernel is the inode of the cgroup directory, so the sensor reads the directory tree at /sys/fs/cgroup, or /sys/fs/cgroup/unified on hybrid hosts, without extra privileges or a runtime socket. It recognizes directories named after a 64-digit container ID, bare or in the docker, cri-containerd, crio and libpod scope forms, and reports the first 12 digits, as `docker ps` does. Nested cgroups inherit the ID. Without a cgroup v2 mount, or when a cgroup cannot be resolved, the container field stays empty.

An unknown cgroup ID triggers a scan, at most once a second, of up to 16,384 directories. IDs are resolved when a record is read and are not filled in later. A very short-lived container can therefore stay unlabelled, as can the first events of a cgroup created just after a scan, and cgroups beyond the limit. Removed cgroups are remembered, up to 65,536 entries, for records still in the ring. Names are taken from the directory tree as found: a user allowed to create cgroups can choose a name that imitates a container. A sensor running in its own cgroup namespace sees only that subtree. A scan of 5,000 cgroups took about 35 ms on the Linux 6.18 development machine.

The optional SENTINEL_CONTAINERS file maps observed numeric cgroup IDs to operator-supplied labels, one pair separated by whitespace per line. The operator map wins over a discovered ID. Supply a trusted current mapping and restart after changes.

SENTINEL_QUEUE sets the userspace bound from 1 to 65,536 records, default 4,096. When full, new records are dropped. Counters include failed ring submissions and invalid records. The dispatcher retries transient failures with the same IDs and capped exponential backoff. Invalid batches are discarded and counted. A persistent authentication rejection stops dispatch. Heartbeats carry counters every ten seconds when idle. Counters reset on process restart. SIGTERM detaches probes, drains the ring and allows six seconds for queued delivery. A crash or prolonged outage can lose unconfirmed records. There is no disk spool.

## Run the sensor on the host kernel

This loads and attaches the probes on the running kernel, so use a disposable x86-64 machine with tracefs mounted. It needs root, Go, Python 3, OpenSSL, setpriv and the sensor prerequisites. Run from the repository root.

```sh
make generate
(cd agent && cargo build --locked)
sudo env "PATH=$PATH" python3 tests/kernel/native.py agent/target/debug/sentinel-agent
```

The harness creates temporary lab certificates, builds the loopback receiver on 127.0.0.1:9443 and starts the sensor through setpriv with only CAP_BPF and CAP_PERFMON in its bounding set. It first checks that the sensor refuses to start with an empty bounding set. It then requires exec, TCP attempt and exit from three client processes it launches, each with the harness as creator and a CLOSE outcome. A client of a listening port must end in ESTABLISHED, and one whose SYN is ignored in CLOSE once a kernel timer expires, still under its own PID. The test also requires zero effective capabilities after attachment, no dropped records and a clean exit on SIGTERM. A further client joins a cgroup named like a Docker container and must carry its ID, while the others must carry none. With `--docker` the harness also starts a pinned BusyBox container without a network and requires its real ID on a loopback attempt. A second run stops the sensor while 60,000 attempts overflow the ring and requires every one of them to be delivered or counted as dropped. It prints the kernel release. CI runs it on the ubuntu-22.04 and ubuntu-24.04 hosted runners, and boots the guest below with the Ubuntu 5.15 kernel.

## Reproduce the kernel check

Install qemu-system-x86, a static BusyBox with wget, a trusted readable BPF-enabled x86-64 Linux kernel image, Python 3 and OpenSSL. Run from the repository root after installing the Go toolchain and sensor prerequisites.

```sh
make generate
(cd agent && cargo build --locked)
python3 tests/kernel/guest.py /path/to/vmlinuz agent/target/debug/sentinel-agent --busybox /usr/bin/busybox
```

Use only trusted binaries because the harness invokes ldd. It builds an ephemeral initramfs with short-lived lab certificates, the agent and a loopback-only Go mTLS test receiver. The guest mounts tracefs and attempts a connection to a deliberately closed loopback port. A connection refusal is expected. Passing requires the correlated events and successful termination. The guest has no external network or host disk mount.

## Kernel to browser test

This variant sends the guest sensor's own batches to the real Go ingestion listener. Use a disposable Linux x86-64 test machine with the dependencies above, QEMU user networking with guest forwarding, a kernel with the Intel e1000 driver, Docker and Chromium. Run from a trusted checkout. If e1000 is built in, omit E1000_MODULE. Otherwise provide the matching uncompressed or xz-compressed kernel module.

```sh
make build
(cd agent && cargo build --locked)
(cd frontend && npx playwright install chromium)
KERNEL_IMAGE=/path/to/vmlinuz E1000_MODULE=/path/to/e1000.ko.xz \
  BUSYBOX=/usr/bin/busybox tests/integration/check.sh
```

By default the harness runs a disposable pinned ClickHouse container. Alternatively set CLICKHOUSE_BIN to the absolute path of a trusted ClickHouse 25.8 binary. This runs a temporary instance on 127.0.0.1:18123 with an isolated data directory. Use a non-root account. The application uses loopback ports 18443 and 19444. CHROMIUM_PATH can select a local browser.

The guest receives the temporary agent identity and public CA only. QEMU restricts networking to an explicit TCP forward from 10.0.2.100:19444 to the host ingestion listener. Each connection starts a byte relay. The guest maps localhost to the forwarded address to match the server certificate. The destination 203.0.113.42 is assigned to guest loopback. A refused wget attempt there exercises the default destination policy without contacting an external system.

After the guest shuts down, the harness restarts Go and uses Chromium to check the stored parent, PID, exec, TCP attempt, exit and sensor counters. An administrator acknowledges the detection. A second restart verifies the same evidence and persisted acknowledgment as a viewer. The original loopback guest test and deterministic Rust producer remain available independently.

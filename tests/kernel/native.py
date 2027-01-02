"""Run the real sensor against the host kernel. Root, disposable machines only."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

CAP_PERFMON, CAP_BPF = 38, 39
BUSYBOX = "busybox@sha256:ab3c17bffe320906cb217e1ef8d840a2c188a4a133b53216f6f10acb6360981d"


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def wait_for(condition, what, processes):
    deadline = time.monotonic() + 15
    while not condition():
        for name, process in processes.items():
            check(process.poll() is None, f"{name} exited while waiting for {what}")
        check(time.monotonic() < deadline, f"timed out waiting for {what}")
        time.sleep(0.1)


def records(path, kind):
    # The receiver may still be writing the last line.
    lines = path.read_text().split("\n")[:-1] if path.exists() else []
    return [record[kind] for line in lines if kind in (record := json.loads(line))]


def capabilities(pid):
    """Every capability field of every thread, as (name, mask) pairs."""
    found = set()
    for status in Path(f"/proc/{pid}/task").glob("*/status"):
        for line in status.read_text().splitlines():
            if line.startswith("Cap"):
                name, mask = line.split()
                found.add((name.rstrip(":"), int(mask, 16)))
    return found


def sensor(agent, bounding):
    # As root, execve grants exactly what remains in the bounding set. Capabilities
    # go by number because setpriv on Ubuntu 22.04 does not know the newer names.
    return ["setpriv", f"--bounding-set={bounding}", "--inh-caps=-all", "--", agent]


def flood(port, attempts):
    """Start many refused connections without waiting for the sensor."""
    for _ in range(attempts):
        with socket.socket() as client:
            client.connect_ex(("127.0.0.1", port))


def cgroup_root():
    for root in (Path("/sys/fs/cgroup"), Path("/sys/fs/cgroup/unified")):
        if (root / "cgroup.controllers").is_file():
            return root
    check(False, "no cgroup v2 mount")


@contextmanager
def container_cgroup():
    """A cgroup named like a Docker container on a systemd host."""
    container = secrets.token_hex(32)
    path = cgroup_root() / f"docker-{container}.scope"
    path.mkdir()
    try:
        yield path, container[:12]
    finally:
        path.rmdir()


@contextmanager
def docker_container(port):
    """A real container that keeps connecting to its own, closed loopback port."""
    script = f"while :; do wget -q -T 1 -O /dev/null http://127.0.0.1:{port}; sleep 0.2; done"
    container = subprocess.run(
        ["docker", "run", "-d", "--network", "none", BUSYBOX, "sh", "-c", script],
        check=True, stdout=subprocess.PIPE, text=True,
    ).stdout.strip()
    try:
        yield container[:12]
    finally:
        subprocess.run(["docker", "rm", "-f", container], check=True, capture_output=True)


def run(agent, work, docker):
    keys = work / "keys"
    events = work / "events.jsonl"
    subprocess.run(["scripts/lab-keys.sh", keys], check=True, capture_output=True)
    subprocess.run(
        ["go", "build", "-o", work / "receiver", "../tests/kernel/receiver.go"],
        cwd="backend", env={**os.environ, "CGO_ENABLED": "0"}, check=True,
    )
    environment = {
        "SENTINEL_AGENT": "node-1",
        "SENTINEL_HOST": "lab.local",
        "SENTINEL_ENDPOINT": "https://127.0.0.1:9443",
        "SENTINEL_CA": str(keys / "agent" / "ca.crt"),
        "SENTINEL_CERT": str(keys / "agent" / "agent.crt"),
        "SENTINEL_KEY": str(keys / "agent" / "agent.key"),
    }

    # Otherwise valid configuration, so only the missing capabilities can stop it.
    try:
        refused = subprocess.run(
            sensor(agent, "-all"), env={**os.environ, **environment},
            capture_output=True, text=True, timeout=10,
        )
    except subprocess.TimeoutExpired:
        check(False, "sensor kept running without capabilities")
    check(refused.returncode != 0, "sensor succeeded without capabilities")
    check("missing effective CAP_BPF and/or CAP_PERFMON" in refused.stderr,
          f"sensor failed for another reason: {refused.stderr.strip()}")
    print("OK: refuses to start without capabilities")

    processes = {}
    logs = {name: work / f"{name}.log" for name in ("receiver", "sensor")}

    def start(name, command, **options):
        with logs[name].open("wb") as log:
            processes[name] = subprocess.Popen(command, stdout=log, stderr=log, **options)
        return processes[name]

    passed = False
    try:
        server = keys / "server"
        start("receiver", [work / "receiver", "-dir", server, "-events", events])
        command = sensor(agent, f"-all,+cap_{CAP_BPF},+cap_{CAP_PERFMON}")
        daemon = start("sensor", command, env={**os.environ, **environment})
        # The first heartbeat follows attachment and the capability drop.
        wait_for((server / "ready").exists, "the first heartbeat", processes)

        held = capabilities(daemon.pid)
        only = 1 << CAP_BPF | 1 << CAP_PERFMON
        check({mask for name, mask in held if name == "CapBnd"} == {only},
              f"bounding set is not just CAP_BPF and CAP_PERFMON: {held}")
        check({mask for name, mask in held if name in ("CapEff", "CapPrm")} == {0},
              f"capabilities retained after attachment: {held}")
        print("OK: bounded to CAP_BPF and CAP_PERFMON, CapEff zero after attachment")

        loopback = ("127.0.0.1", 0)
        with (socket.socket() as closed,
              socket.create_server(loopback) as listening,
              socket.create_server(loopback, backlog=0) as full,
              socket.create_connection(full.getsockname())):
            # Bound but not listening: a port on which every attempt is refused.
            closed.bind(loopback)
            port, open_port, silent_port = (s.getsockname()[1] for s in (closed, listening, full))

            def launch(port, cgroup=None):
                code = ("import socket; s = socket.socket(); "
                        "s.setsockopt(socket.IPPROTO_TCP, socket.TCP_SYNCNT, 1); "
                        f"s.connect_ex(('127.0.0.1', {port}))")
                # Joining before exec puts every record of the client in the cgroup.
                join = cgroup and (lambda: (cgroup / "cgroup.procs").write_text("0"))
                return subprocess.Popen([sys.executable, "-c", code], preexec_fn=join)

            def connect(port, cgroup=None):
                client = launch(port, cgroup)
                check(client.wait(timeout=10) == 0, "client process failed")
                return client.pid

            def observed(pid):
                return [e for e in records(events, "event") if e.get("pid") == pid]

            def complete(pids):
                wait_for(lambda: all({"exec", "connect", "outcome", "exit"}
                                     <= {e["type"] for e in observed(pid)} for pid in pids),
                         f"exec, connect, outcome and exit of PIDs {pids}", processes)

            # The accept queue is full, so the kernel drops each SYN. A timer closes
            # the socket later, in the context of whatever task is then running.
            silent = launch(silent_port)
            # PID to container, port and final state.
            clients = {connect(port): ("", port, "CLOSE") for _ in range(3)}
            clients[connect(open_port)] = ("", open_port, "ESTABLISHED")
            check(len(clients) == 4, f"client PIDs are not distinct: {clients}")
            complete(clients)

            with container_cgroup() as (cgroup, container):
                # The first records can miss the rate-limited scan, and stay unlabelled.
                deadline = time.monotonic() + 15
                labels = set()
                while container not in labels:
                    check(time.monotonic() < deadline, f"container {container} never resolved")
                    early = connect(port, cgroup)
                    complete([early])
                    labels = {e.get("container", "") for e in observed(early)}
                    check(labels <= {"", container}, f"wrong container for PID {early}: {labels}")
                    time.sleep(0.2)
                pid = connect(port, cgroup)
                clients[pid] = (container, port, "CLOSE")
                complete([pid])

            if docker:
                with docker_container(port) as container:
                    wait_for(lambda: {"connect", "outcome"} <= {
                        e["type"] for e in records(events, "event")
                        if e.get("dport") == port and e.get("container") == container},
                             f"a settled connection from Docker container {container}", processes)
                    print(f"OK: Docker container {container} identified")

            check(silent.wait(timeout=15) == 0, "client process failed")
            clients[silent.pid] = ("", silent_port, "CLOSE")
            complete([silent.pid])

        before = len(records(events, "counters"))
        daemon.send_signal(signal.SIGTERM)
        check(daemon.wait(timeout=10) == 0, f"sensor exit status {daemon.returncode} after SIGTERM")
        print("OK: SIGTERM exits 0")

        for pid, (container, port, state) in clients.items():
            seen = observed(pid)
            check(sorted(e["type"] for e in seen) == ["connect", "exec", "exit", "outcome"],
                  f"unexpected events for PID {pid}: {seen}")
            check(all(e.get("ppid") == os.getpid() for e in seen),
                  f"PID {pid} does not have the harness {os.getpid()} as ppid: {seen}")
            check(all(e.get("container", "") == container for e in seen),
                  f"PID {pid} is not in container {container!r}: {seen}")
            attempt = next(e for e in seen if e["type"] == "connect")
            check((attempt.get("protocol"), attempt.get("dst"), attempt.get("dport"))
                  == ("tcp", "127.0.0.1", port), f"wrong endpoint for PID {pid}: {attempt}")
            outcome = next(e for e in seen if e["type"] == "outcome")
            check((outcome["attempt_id"], outcome["state"]) == (attempt["id"], state),
                  f"PID {pid} did not end in {state}: {seen}")
            check(all(outcome.get(k) == attempt.get(k) for k in ("process", "protocol", "dst", "dport")),
                  f"outcome of PID {pid} describes another attempt: {seen}")
            elapsed = outcome["timestamp_ms"] - attempt["timestamp_ms"]
            print(f"OK: PID {pid} exec, connect 127.0.0.1:{port}, {state} after {elapsed} ms, exit, "
                  f"ppid {os.getpid()}, container {container or 'none'}")
            if pid == silent.pid:
                check(elapsed >= 900, f"PID {pid} was not closed by a timeout")

        counters = records(events, "counters")
        check(len(counters) > before, "no final counters after SIGTERM")
        check(all(c["dropped"] == 0 for c in counters), f"records dropped: {counters[-1]}")
        print(f"OK: dropped == 0 ({counters[-1]['observed']} observed)")

        # A stopped sensor cannot drain the 4 MiB ring, so the kernel must drop and
        # count. Every attempt is then either delivered or reported as dropped.
        before = len(counters)
        daemon = start("sensor", command, env={**os.environ, **environment})
        wait_for(lambda: len(records(events, "counters")) > before, "the second sensor", processes)
        daemon.send_signal(signal.SIGSTOP)
        flood(port, 60_000)
        daemon.send_signal(signal.SIGCONT)
        daemon.send_signal(signal.SIGTERM)
        check(daemon.wait(timeout=20) == 0, f"sensor exit status {daemon.returncode} after overload")
        last = records(events, "counters")[-1]
        # Each attempt also has an outcome.
        check(last["observed"] >= 120_000, f"kernel losses are not counted: {last}")
        check(last["dropped"] > 0 and last["observed"] == last["transmitted"] + last["dropped"],
              f"counters do not add up: {last}")
        print(f"OK: overload accounted for, {last['dropped']} of {last['observed']} dropped")
        passed = True
    finally:
        for process in processes.values():
            if process.poll() is None:
                process.kill()
                process.wait()
        if not passed:
            for name, log in logs.items():
                if log.exists():
                    print(f"--- {name} log\n{log.read_text(errors='replace')[-4000:]}")


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("agent", type=Path)
parser.add_argument("--docker", action="store_true", help="also identify a real Docker container")
args = parser.parse_args()
check(os.geteuid() == 0, "run as root")
# Turn a cancelled run into an exception so that cleanup still happens.
signal.signal(signal.SIGTERM, lambda *_: sys.exit("interrupted"))
print("kernel", os.uname().release, flush=True)
with tempfile.TemporaryDirectory() as folder:
    run(str(args.agent.resolve(strict=True)), Path(folder), args.docker)
print("NATIVE_TEST_OK")

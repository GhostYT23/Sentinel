"""Run the real sensor against the host kernel. Root, disposable machines only."""
import argparse
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

CAP_PERFMON, CAP_BPF = 38, 39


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


def run(agent, work):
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

        # Bound but not listening: a port on which every attempt is refused.
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            port = closed.getsockname()[1]
            code = f"import socket; socket.socket().connect_ex(('127.0.0.1', {port}))"
            clients = []
            for _ in range(3):
                client = subprocess.Popen([sys.executable, "-c", code])
                check(client.wait(timeout=10) == 0, "client process failed")
                clients.append(client.pid)
        check(len(set(clients)) == 3, f"client PIDs are not distinct: {clients}")

        def observed(pid):
            return [e for e in records(events, "event") if e.get("pid") == pid]

        wait_for(lambda: all({"exec", "connect", "exit"} <= {e["type"] for e in observed(pid)}
                             for pid in clients),
                 f"exec, connect and exit of PIDs {clients}", processes)

        before = len(records(events, "counters"))
        daemon.send_signal(signal.SIGTERM)
        check(daemon.wait(timeout=10) == 0, f"sensor exit status {daemon.returncode} after SIGTERM")
        print("OK: SIGTERM exits 0")

        for pid in clients:
            seen = observed(pid)
            check(sorted(e["type"] for e in seen) == ["connect", "exec", "exit"],
                  f"unexpected events for PID {pid}: {seen}")
            check(all(e.get("ppid") == os.getpid() for e in seen),
                  f"PID {pid} does not have the harness {os.getpid()} as ppid: {seen}")
            connect = next(e for e in seen if e["type"] == "connect")
            check((connect.get("protocol"), connect.get("dst"), connect.get("dport"))
                  == ("tcp", "127.0.0.1", port), f"wrong endpoint for PID {pid}: {connect}")
            print(f"OK: PID {pid} exec, connect 127.0.0.1:{port}, exit, ppid {os.getpid()}")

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
        check(last["observed"] >= 60_000, f"kernel losses are not counted: {last}")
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
args = parser.parse_args()
check(os.geteuid() == 0, "run as root")
# Turn a cancelled run into an exception so that cleanup still happens.
signal.signal(signal.SIGTERM, lambda *_: sys.exit("interrupted"))
print("kernel", os.uname().release, flush=True)
with tempfile.TemporaryDirectory() as folder:
    run(str(args.agent.resolve(strict=True)), Path(folder))
print("NATIVE_TEST_OK")

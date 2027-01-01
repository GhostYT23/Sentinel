"""Assemble a disposable Linux initramfs from trusted local binaries."""
import argparse
import lzma
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("kernel", type=Path)
parser.add_argument("agent", type=Path)
parser.add_argument("--busybox", default="/usr/bin/busybox", type=Path)
parser.add_argument("--agent-keys", type=Path, help="Use the integration server and its client credentials")
parser.add_argument("--e1000-module", type=Path, help="Matching e1000.ko or e1000.ko.xz for a modular kernel")
args = parser.parse_args()
os.umask(0o077)

with tempfile.TemporaryDirectory() as work:
    folder = Path(work)
    paths = {
        "init": Path(__file__).with_name("init"),
        "bin/busybox": args.busybox,
        "sentinel-agent": args.agent,
    }
    network = ["-nic", "none"]
    if args.agent_keys:
        # Only the client identity enters the VM. No default route, host
        # filesystem, inbound ports or unrestricted internet access.
        keys = args.agent_keys
        network = [
            "-netdev", "user,id=lab,restrict=on,guestfwd=tcp:10.0.2.100:19444-cmd:python3 tests/kernel/forward.py",
            "-device", "e1000,netdev=lab,romfile=",
        ]
        paths["etc/hosts"] = folder / "hosts"
        paths["etc/hosts"].write_text("10.0.2.100 localhost\n")
        if args.e1000_module:
            module = args.e1000_module
            if module.suffix == ".xz":
                module = folder / "e1000.ko"
                module.write_bytes(lzma.decompress(args.e1000_module.read_bytes()))
            paths["e1000.ko"] = module
    else:
        keys = folder / "keys" / "agent"
        subprocess.run(["scripts/lab-keys.sh", keys.parent], check=True)
        subprocess.run(
            ["go", "build", "-ldflags=-s -w", "-o", folder / "receiver",
             "../tests/kernel/receiver.go"],
            cwd="backend", env={**os.environ, "CGO_ENABLED": "0"}, check=True,
        )
        paths["receiver"] = folder / "receiver"
        for file in ("server.key", "server.crt"):
            paths[file] = keys.parent / "server" / file
    for file in ("agent.crt", "agent.key", "ca.crt"):
        paths[file] = keys / file
    for line in subprocess.check_output(["ldd", args.agent], text=True).splitlines():
        match = re.search(r"(/[^ ]+) ", line)
        if match:
            source = Path(match.group(1))
            paths[str(source).lstrip("/")] = source

    # Linux newc format (Documentation/driver-api/early-userspace/buffer-format.rst).
    archive = folder / "guest.img"
    with archive.open("wb") as stream:
        def entry(name, mode, data=b"", major=0, minor=0):
            name = name.encode() + b"\0"
            header = [stream.tell(), mode, 0, 0, 1, 0, len(data), 0, 0,
                      major, minor, len(name), 0]
            stream.write(b"070701" + b"".join(b"%08x" % v for v in header) + name)
            stream.write(bytes(-stream.tell() % 4))
            stream.write(data)
            stream.write(bytes(-stream.tell() % 4))

        dirs = {"bin", "sys", "dev", "proc", "tmp"}
        for path in paths:
            dirs.update(str(p) for p in Path(path).parents if str(p) != ".")
        for path in sorted(dirs):
            entry(path, stat.S_IFDIR | 0o755)
        entry("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
        for path, source in paths.items():
            entry(path, stat.S_IFREG | 0o700, source.read_bytes())
        entry("TRAILER!!!", 0)

    result = subprocess.run(
        ["qemu-system-x86_64", "-machine", "accel=tcg", "-cpu", "max",
         "-m", "768", "-smp", "2", "-nodefaults", "-no-reboot",
         "-display", "none", "-serial", "stdio", *network,
         "-kernel", args.kernel, "-initrd", archive,
         "-append", "console=ttyS0 quiet panic=1"],
        check=False, timeout=300, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    print(result.stdout.decode(errors="replace"))
    result.check_returncode()
    pids = set(re.findall(rb"KERNEL_TEST_OK (\d+)", result.stdout))
    if args.agent_keys:
        if not re.search(rb"CapEff:\s+0+\s", result.stdout):
            raise SystemExit("Missing proof of zero effective capabilities")
    elif len(pids) != 3:
        raise SystemExit("Expected three correlated PIDs")
    if b"SHUTDOWN_OK" not in result.stdout:
        raise SystemExit("Missing correlated telemetry or clean shutdown")

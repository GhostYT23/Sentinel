"""One fixed loopback connection per QEMU guest TCP session. TLS stays end to end."""
import os
import select
import socket

with socket.create_connection(("127.0.0.1", 19444), timeout=5) as server:
    server.settimeout(None)
    while True:
        ready, _, _ = select.select([0, server], [], [], 90)
        if not ready:
            break
        if 0 in ready:
            data = os.read(0, 65536)
            if not data:
                break
            server.sendall(data)
        if server in ready:
            data = server.recv(65536)
            if not data:
                break
            while data:
                data = data[os.write(1, data):]

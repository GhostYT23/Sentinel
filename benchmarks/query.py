"""Measure serial local HTTP calls against the explicitly simulated server."""
import http.client
import json
import math
import platform
import sys
import time

conn = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 8090, timeout=5)


def request(resource):
    start = time.perf_counter_ns()
    conn.request("GET", "/api/" + resource)
    response = conn.getresponse()
    data = response.read()
    elapsed = (time.perf_counter_ns() - start) / 1e6
    if response.status != 200:
        raise RuntimeError(response.status)
    return json.loads(data), elapsed


if not request("session")[0]["demo"]:
    raise SystemExit("Run against the loopback demo only")
print(platform.platform(), "events", request("metrics")[0]["events"])
for path in ("metrics", "events?limit=50", "connections?limit=100", "detections"):
    for _ in range(10):
        request(path)
    start = time.monotonic()
    samples = sorted(request(path)[1] for _ in range(100))
    print(path, "seconds", round(time.monotonic() - start, 3),
          "ms", {p: round(samples[math.ceil(p * len(samples) / 100) - 1], 3)
                 for p in (50, 95, 99)})

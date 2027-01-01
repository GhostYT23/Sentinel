import { describe, it, expect } from "vitest";
import type { Telemetry } from "./api";
import { organize } from "./graph";
import { treeOrder } from "./explore";
import { endpoint, absolute } from "./ui";
const event: Telemetry = {
  agent: "a",
  id: "1",
  host: "a",
  type: "connect",
  pid: 2,
  ppid: 1,
  timestamp: 1000,
  process: "api",
  container: "one",
  protocol: "tcp",
  src: "192.0.2.1",
  sport: 12000,
  dst: "192.0.2.2",
  dport: 443,
  state: "SYN_SENT",
};
describe("network path aggregation", () => {
  it("groups observations by observed host, process identity and endpoint", () => {
    const graph = organize([
      event,
      { ...event, id: "2" },
      { ...event, id: "3", container: "two" },
      { ...event, id: "4", host: "b" },
    ]);
    expect(graph.columns.map((groups) => groups.length)).toEqual([2, 3, 1]);
    expect(graph.links.length).toBe(6);
    expect(graph.links.filter((l) => l.events.length === 2)).toHaveLength(2);
    expect(graph.columns[2][0].events).toHaveLength(4);
  });
  it("caps unique nodes and never leaves orphaned edges", () => {
    const graph = organize(
      [
        event,
        { ...event, id: "2", dport: 8080 },
        { ...event, id: "3", host: "b" },
      ],
      1,
    );
    expect(graph.shown).toBe(1);
    expect(graph.links).toHaveLength(2);
    expect(graph.columns.map((groups) => groups.length)).toEqual([1, 1, 1]);
  });
});
describe("ancestry", () => {
  it("orders children by host and never recurses endlessly on reused IDs", () => {
    const parent = { ...event, id: "2", pid: 1, ppid: null };
    const unrelated = { ...event, host: "b" };
    const cycle = { ...event, pid: 3, ppid: 3 };
    const rows = treeOrder([event, unrelated, parent, cycle]);
    expect(rows.map((r) => [r.event, r.depth])).toEqual([
      [unrelated, 0],
      [parent, 0],
      [event, 1],
      [cycle, 0],
    ]);
  });
});
it("distinguishes IPv6 and unknown endpoints and labels UTC timestamps", () => {
  expect(endpoint("2001:db8::1", 443)).toBe("[2001:db8::1]:443");
  expect(endpoint("", 0)).toBe("—");
  expect(absolute(1000)).toBe("1970-01-01 00:00:01.000 UTC");
});

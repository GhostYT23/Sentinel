import { describe, it, expect } from "vitest";
import type { Telemetry } from "./api";
import { organize, tally, noneEstablished } from "./graph";
import { surrounding, treeOrder } from "./explore";
import { endpoint, absolute, outcomeText } from "./ui";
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
  attempt: "",
  outcome: "",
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
describe("connection outcomes", () => {
  const established: Telemetry = { ...event, outcome: "established" };
  const closed: Telemetry = { ...event, outcome: "closed" };
  const record: Telemetry = {
    ...event,
    type: "outcome",
    state: "CLOSE",
    attempt: "1",
  };
  it("counts mixed, all-closed and pending links", () => {
    const mixed = [established, closed, closed, event];
    expect(tally(mixed)).toEqual({ established: 1, closed: 2, pending: 1 });
    expect(noneEstablished(mixed)).toBe(false);
    expect(noneEstablished([closed, closed])).toBe(true);
    expect(noneEstablished([closed, event])).toBe(true);
    expect(noneEstablished([event, event])).toBe(false);
    expect(noneEstablished([])).toBe(false);
  });
  it("never counts an outcome record as a connection", () => {
    const graph = organize([closed, record]);
    expect(graph.shown).toBe(1);
    expect(graph.links.map((l) => l.events.length)).toEqual([1, 1]);
    expect(tally([closed, record])).toEqual(tally([closed]));
  });
  it("names outcomes without reading the unknown as success", () => {
    expect(outcomeText(established)).toBe("Established");
    expect(outcomeText(closed)).toBe("Closed before established");
    expect(outcomeText(record)).toBe("Closed before established");
    expect(outcomeText({ ...record, state: "ESTABLISHED" })).toBe(
      "Established",
    );
    for (const unknown of [
      event,
      { ...record, state: "" },
      { ...event, outcome: "later" as Telemetry["outcome"] },
    ])
      expect(outcomeText(unknown)).toBe("Pending or not observed");
    expect(outcomeText({ ...event, type: "exec" })).toBeUndefined();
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
describe("events around a trigger", () => {
  const at = (id: string, timestamp: number) => ({ ...event, id, timestamp });
  const ids = (events: Telemetry[]) => events.map((e) => e.id).join(" ");
  const trigger = at("t", 50);
  it("keeps the nearest events of each side in order, without duplicates", () => {
    const past = [trigger, at("c", 50), at("b", 40), at("a", 30)];
    const next = [at("c", 50), trigger, at("x", 60), at("y", 70), at("z", 80)];
    expect(ids(surrounding(trigger, [...past, ...next], 2))).toBe("b c t x y");
  });
  it("shows the trigger even when the server no longer returns it", () => {
    expect(ids(surrounding(trigger, [], 2))).toBe("t");
    expect(ids(surrounding(trigger, [at("x", 60)], 2))).toBe("t x");
  });
});

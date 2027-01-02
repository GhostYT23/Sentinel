import type { Telemetry } from "./api";
import { endpoint, outcomeOf } from "./ui";
export type Group = {
  key: string;
  label: string;
  detail: string;
  events: Telemetry[];
};
export type Link = Group & { from: string; to: string };
// Counts connection attempts by outcome. Other records are not attempts.
export function tally(events: Telemetry[]) {
  const counts = { established: 0, closed: 0, pending: 0 };
  for (const e of events) if (e.type === "connect") counts[outcomeOf(e)!]++;
  return counts;
}
// Pending attempts are no evidence either way.
export function noneEstablished(events: Telemetry[]) {
  const { established, closed } = tally(events);
  return closed > 0 && established === 0;
}
export function organize(events: Telemetry[], limit = 12) {
  const columns = [
    new Map<string, Group>(),
    new Map<string, Group>(),
    new Map<string, Group>(),
  ];
  const links = new Map<string, Link>();
  let shown = 0;
  for (const e of events) {
    // An outcome record settles an attempt; it is not a second connection.
    if (e.type !== "connect") continue;
    const labels = [e.host, e.process || "Unknown", endpoint(e.dst, e.dport)];
    const details = [
      "Host",
      e.container || "PID " + e.pid,
      e.protocol.toUpperCase(),
    ];
    const ids = [
      "h" + e.host,
      "p" + JSON.stringify([e.host, e.process, e.pid, e.container]),
      "e" + labels[2],
    ];
    if (ids.some((id, i) => !columns[i].has(id) && columns[i].size >= limit))
      continue;
    shown++;
    ids.forEach((key, i) => {
      const group = columns[i].get(key) ?? {
        key,
        label: labels[i],
        detail: details[i],
        events: [] as Telemetry[],
      };
      group.events.push(e);
      columns[i].set(key, group);
      if (i === 0) return;
      const from = ids[i - 1];
      const id = JSON.stringify([from, key]);
      const link = links.get(id) ?? {
        key: id,
        from,
        to: key,
        label: labels[i - 1] + " → " + labels[i],
        detail: "Observed path",
        events: [] as Telemetry[],
      };
      link.events.push(e);
      links.set(id, link);
    });
  }
  const ordered: Group[][] = [];
  for (const column of columns) {
    const prev = ordered.at(-1);
    function center(group: Group) {
      if (!prev) return 0;
      let sum = 0;
      prev.forEach((parent, index) => {
        sum +=
          index *
          (links.get(JSON.stringify([parent.key, group.key]))?.events.length ??
            0);
      });
      return sum / group.events.length;
    }
    ordered.push(
      [...column.values()].sort(
        (a, b) => center(a) - center(b) || a.label.localeCompare(b.label),
      ),
    );
  }
  return { columns: ordered, links: [...links.values()], shown };
}

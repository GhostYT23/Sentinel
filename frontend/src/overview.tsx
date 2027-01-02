import { useState } from "react";
import {
  ArrowRight,
  Cpu,
  Server,
  ShieldAlert,
  Network,
  Globe,
} from "lucide-react";
import { scaleLinear } from "@visx/scale";
import { AreaClosed, LinePath } from "@visx/shape";
import {
  useResource,
  type Metrics,
  type Bucket,
  type Page,
  type Agent,
  type Telemetry,
} from "./api";
import { Panel, Result, Empty, clock, count, age, absolute } from "./ui";
import { Detections } from "./security";
function Link({ href, label }: { href: string; label: string }) {
  return (
    <a className="more" href={"#" + href}>
      {label}
      <ArrowRight size={14} />
    </a>
  );
}
const series = [
  {
    name: "Connections",
    color: "#689eff",
    value: (b: Bucket) => b.connections,
  },
  {
    name: "Process events",
    color: "#46d3bc",
    value: (b: Bucket) => b.processes,
  },
];
function Trend({ data }: { data: Bucket[] }) {
  const [hover, setHover] = useState<number>();
  const max = Math.max(
    4,
    ...data.flatMap((b) => series.map((s) => s.value(b))),
  );
  const step = 10 ** Math.max(0, Math.floor(Math.log10(max / 4)));
  const ceiling = Math.ceil(max / 4 / step) * 4 * step;
  const yScale = scaleLinear({ domain: [0, ceiling], range: [190, 0] });
  const x = (_: Bucket, i: number) => (i * 600) / (data.length - 1);
  const p = hover === undefined ? undefined : data[hover];
  return (
    <div className="chart-area">
      <div className="legend">
        {series.map((s) => (
          <span key={s.name}>
            <i style={{ background: s.color }} />
            {s.name}
          </span>
        ))}
        <span>UTC</span>
      </div>
      <div
        className="plot"
        onPointerLeave={() => setHover(undefined)}
        onPointerMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          setHover(
            Math.round(((e.clientX - r.left) / r.width) * (data.length - 1)),
          );
        }}
      >
        {[0, 1, 2, 3, 4].map((i) => (
          <div key={i} style={{ top: i * 25 + "%" }} className="gridline">
            <span>{count(((4 - i) * ceiling) / 4)}</span>
          </div>
        ))}
        <svg
          viewBox="0 0 600 190"
          preserveAspectRatio="none"
          role="img"
          aria-label="Connection and process event counts by time bucket"
        >
          {series.map((s, i) => (
            <g key={s.name}>
              <defs>
                <linearGradient id={"gradient" + i} x1={0} x2={0} y1={0} y2={1}>
                  <stop offset="0%" stopColor={s.color} stopOpacity=".33" />
                  <stop offset="100%" stopColor={s.color} stopOpacity=".025" />
                </linearGradient>
              </defs>
              <AreaClosed
                data={data}
                x={x}
                y={(d) => yScale(s.value(d))}
                yScale={yScale}
                fill={"url(#gradient" + i + ")"}
              />
              <LinePath
                data={data}
                x={x}
                y={(d) => yScale(s.value(d))}
                stroke={s.color}
                strokeWidth={2}
                vectorEffect="non-scaling-stroke"
                strokeLinejoin="round"
              />
            </g>
          ))}
        </svg>
        <div className="ticks">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <span key={i}>
              {clock(
                data[Math.round((i * (data.length - 1)) / 5)].timestamp,
              ).slice(0, 5)}
            </span>
          ))}
        </div>
        {p && hover !== undefined && (
          <div className="hover" style={{ left: x(p, hover) / 6 + "%" }}>
            <div style={hover > data.length / 2 ? { right: 6 } : { left: 6 }}>
              {clock(p.timestamp)} UTC
              {series.map((s) => (
                <span key={s.name} style={{ color: s.color }}>
                  {s.name} · {count(s.value(p))}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
function Summary({ m }: { m: Metrics }) {
  return (
    <div className="metrics">
      {(
        [
          [Server, "Active hosts", m.hosts, "agents"],
          [Cpu, "Observed processes", m.processes, "processes"],
          [
            Network,
            "TCP connections",
            m.connections,
            "topology",
            [count(m.failed) + " not established", "events?outcome=closed"],
          ],
          [
            ShieldAlert,
            "Detections",
            m.detections,
            "security",
            [count(m.open) + " open", "security?status=open"],
          ],
        ] as const
      ).map(([Icon, title, n, path, detail]) => (
        <div key={path} className="metric panel">
          <a href={"#" + path}>
            <Icon size={18} />
            {title}
          </a>
          <b>{count(n)}</b>
          {detail && (
            <small>
              <a href={"#" + detail[1]}>{detail[0]}</a>
            </small>
          )}
        </div>
      ))}
    </div>
  );
}
function AgentHealth() {
  const q = useResource<Page<Agent>>(
    "agents",
    { limit: 5, sort: "asc" },
    { range: false },
  );
  return (
    <Panel
      title="Agent health"
      action={<Link href="agents" label="All agents" />}
    >
      <Result query={q}>
        {(data) =>
          data.items.length ? (
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Status</th>
                    <th>Drops</th>
                    <th>Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((a) => (
                    <tr key={a.agent}>
                      <td>
                        <a href="#agents">{a.host}</a>
                      </td>
                      <td>
                        <span
                          className={"status " + (a.online ? "online" : "")}
                        >
                          <i />
                          {a.online ? "Online" : "Offline"}
                        </span>
                      </td>
                      <td className={a.dropped ? "alarm" : ""}>
                        {count(a.dropped)}
                      </td>
                      <td title={absolute(a.lastSeen)}>{age(a.lastSeen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty message="No agents registered" />
          )
        }
      </Result>
    </Panel>
  );
}

function flows(events: Telemetry[]) {
  const sources = new Map<string, number>(),
    targets = new Map<string, number>();
  for (const e of events) {
    sources.set(e.host, (sources.get(e.host) ?? 0) + 1);
    targets.set(e.dst, (targets.get(e.dst) ?? 0) + 1);
  }
  const top = (items: Map<string, number>, n: number) =>
    [...items.keys()]
      .sort((a, b) => items.get(b)! - items.get(a)! || a.localeCompare(b))
      .slice(0, n);
  const to = top(targets, 5);
  const from = top(sources, 5).filter((h) =>
    events.some((e) => e.host === h && to.includes(e.dst)),
  );
  const dest = to.filter((d) =>
    events.some((e) => e.dst === d && from.includes(e.host)),
  );
  return { from, dest };
}
function MiniGraph({ events }: { events: Telemetry[] }) {
  const { from, dest } = flows(events);
  const height = (i: number, n: number) => ((i + 0.5) * 100) / n;
  return (
    <a
      className="mini-map"
      href="#topology"
      aria-label="Inspect network topology"
    >
      <div>
        {from.map((h) => (
          <span key={h}>
            <Server size={13} />
            {h}
          </span>
        ))}
      </div>
      <svg viewBox="0 0 100 100" preserveAspectRatio="none">
        {from.map((host, i) =>
          dest.map((ip, j) => {
            const n = events.filter(
              (e) => e.host === host && e.dst === ip,
            ).length;
            const a = height(i, from.length),
              b = height(j, dest.length);
            return n ? (
              <path
                key={ip}
                d={"M0 " + a + " C45 " + a + " 55 " + b + " 100 " + b}
                fill="none"
                stroke={i % 2 ? "#50d3bb" : "#649cff"}
                strokeOpacity=".78"
                strokeWidth={Math.min(4, 1 + Math.log2(n) * 0.4)}
                vectorEffect="non-scaling-stroke"
              />
            ) : null;
          }),
        )}
      </svg>
      <div>
        {dest.map((ip) => (
          <span key={ip}>
            <Globe size={13} />
            {ip}
          </span>
        ))}
      </div>
    </a>
  );
}
function Topology() {
  const q = useResource<Page<Telemetry>>("connections", { limit: 500 });
  return (
    <Panel
      title="Network topology"
      action={<Link href="topology" label="Explore" />}
    >
      <Result query={q}>
        {(data) =>
          data.items.length ? (
            <>
              <MiniGraph events={data.items} />
              <div className="caption">
                Top paths in the latest {count(data.items.length)} connections
              </div>
            </>
          ) : (
            <Empty />
          )
        }
      </Result>
    </Panel>
  );
}
export function Overview() {
  const q = useResource<Metrics>("metrics");
  return (
    <div className="overview">
      <div className="full">
        <Result query={q}>{(m) => <Summary m={m} />}</Result>
      </div>
      <Panel
        title="Telemetry activity"
        action={
          q.data && (
            <div className="rate">
              <b>{count(q.data.events)}</b> events ·{" "}
              <b>{q.data.rate.toFixed(2)}</b> /s
            </div>
          )
        }
      >
        {q.data?.events ? (
          <Trend data={q.data.trend} />
        ) : q.data ? (
          <Empty />
        ) : q.isPending ? (
          <div className="skeleton" />
        ) : (
          <Empty message="Telemetry unavailable" />
        )}
      </Panel>
      <Topology />
      <Panel
        title="Recent detections"
        action={<Link href="security" label="View all" />}
      >
        <Detections compact />
      </Panel>
      <AgentHealth />
      {q.data && (
        <div className="footnote full">
          {count(q.data.agents)} connected agents · All timestamps in UTC
        </div>
      )}
    </div>
  );
}

import { useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  CornerDownRight,
  Pause,
  Play,
  Server,
} from "lucide-react";
import {
  useResource,
  useRangeChange,
  type Agent,
  type Page,
  type Telemetry,
  type Detection,
  type Params,
} from "./api";
import {
  Field,
  OpenItem,
  Dialog,
  Empty,
  Pager,
  SearchBox,
  EventFacts,
  Result,
  Panel,
  Facts,
  age,
  absolute,
  count,
  endpoint,
  outcomeText,
  Severity,
  useDebounced,
  ClearFilters,
  linked,
  outcomes,
  outcomeOptions,
  title,
} from "./ui";

export function HostFilter({
  value,
  onChange,
}: {
  value: string;
  onChange: (v: string) => void;
}) {
  const agents = useResource<Page<Agent>>(
    "agents",
    { limit: 500, sort: "asc" },
    { range: false },
  );
  const hosts = new Set(agents.data?.items.map((a) => a.host));
  return (
    <Field
      value={value}
      onChange={onChange}
      label="Host"
      options={[
        ["", "All hosts"],
        ...Array.from(hosts, (h) => [h, h] as [string, string]),
      ]}
    />
  );
}
const eventKey = (e: Telemetry) => e.agent + ":" + e.id;
function ActivityList({
  events,
  trigger,
}: {
  events: Telemetry[];
  trigger?: Telemetry;
}) {
  return (
    <div className="activity">
      {events.map((e) => (
        <div
          key={eventKey(e)}
          className={e === trigger ? "trigger" : undefined}
        >
          <time>{absolute(e.timestamp)}</time>
          <strong>
            {title(e.type)} · {e.process}
          </strong>{" "}
          {endpoint(e.dst, e.dport)}
          {outcomeText(e) && " · " + outcomeText(e)}
          {e === trigger && <em>Triggering event</em>}
        </div>
      ))}
    </div>
  );
}
function Activity({ params }: { params: Params }) {
  const log = useResource<Page<Telemetry>>("events", { ...params, limit: 30 });
  return (
    <Result query={log}>
      {(data) =>
        data.items.length ? <ActivityList events={data.items} /> : <Empty />
      }
    </Result>
  );
}
// Merges both sides of an event in the order of the API, by time then key.
// The event itself is always part of the result.
export function surrounding(
  trigger: Telemetry,
  sides: Telemetry[],
  limit: number,
) {
  const unique = new Map(sides.map((e) => [eventKey(e), e]));
  unique.set(eventKey(trigger), trigger);
  const events = [...unique.values()].sort(
    (a, b) => a.timestamp - b.timestamp || (eventKey(a) < eventKey(b) ? -1 : 1),
  );
  const at = events.indexOf(trigger);
  return events.slice(Math.max(0, at - limit), at + limit + 1);
}
export function Timeline({ trigger }: { trigger: Telemetry }) {
  const { host, timestamp } = trigger;
  const size = 20;
  const limit = size + 1;
  const before = useResource<Page<Telemetry>>(
    "events",
    { host, since: timestamp - 60000, until: timestamp, sort: "desc", limit },
    { range: false },
  );
  const after = useResource<Page<Telemetry>>(
    "events",
    { host, since: timestamp, until: timestamp + 60000, sort: "asc", limit },
    { range: false },
  );
  return (
    <>
      <p>
        Up to {size} events of this host on each side of the triggering event,
        within a minute.
      </p>
      <Result query={before}>
        {(past) => (
          <Result query={after}>
            {(next) => (
              <ActivityList
                trigger={trigger}
                events={surrounding(
                  trigger,
                  [...past.items, ...next.items],
                  size,
                )}
              />
            )}
          </Result>
        )}
      </Result>
    </>
  );
}
function ProcessDetail({ event: e }: { event: Telemetry }) {
  const params = { host: e.host, pid: e.pid };
  const detections = useResource<Page<Detection>>("detections", {
    ...params,
    limit: 10,
  });
  return (
    <>
      <EventFacts event={e} />
      <h3>Detections for this host and PID</h3>
      <Result query={detections}>
        {(data) =>
          data.items.length ? (
            data.items.map((d) => (
              <p key={d.id}>
                <Severity level={d.rule.severity} /> {d.rule.name} ·{" "}
                {age(d.timestamp)}
              </p>
            ))
          ) : (
            <Empty />
          )
        }
      </Result>
      <h3>Latest activity · same host and PID</h3>
      <p>PID reuse can include events from another process.</p>
      <Activity params={params} />
    </>
  );
}
export function Events() {
  return <Explorer />;
}
export function Processes() {
  return <Explorer processes />;
}

export function treeOrder(events: Telemetry[]) {
  const children = new Map<string, Telemetry[]>();
  for (const e of events) {
    const key = e.host + ":" + e.ppid;
    children.set(key, [...(children.get(key) || []), e]);
  }
  const seen = new Set<Telemetry>();
  const rows: { event: Telemetry; depth: number }[] = [];
  function visit(event: Telemetry, depth = 0) {
    if (seen.has(event)) return;
    seen.add(event);
    rows.push({ event, depth });
    for (const child of children.get(event.host + ":" + event.pid) || [])
      visit(child, depth + 1);
  }
  const keys = new Set(events.map((e) => e.host + ":" + e.pid));
  events.forEach((e) => {
    if (!keys.has(e.host + ":" + e.ppid)) visit(e);
  });
  events.forEach((e) => visit(e));
  return rows;
}
function Explorer({ processes = false }: { processes?: boolean }) {
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [outcome, setOutcome] = useState(() =>
    processes ? "" : linked("outcome", Object.keys(outcomes)),
  );
  const [host, setHost] = useState("");
  const [container, setContainer] = useState("");
  const [tree, setTree] = useState(false);
  const [sort, setSort] = useState("desc");
  const [offset, setOffset] = useState(0);
  const [selected, select] = useState<Telemetry>();
  const [relative, setRelative] = useState(true);
  const [frozen, freeze] = useState<Page<Telemetry>>();
  const size = tree ? 500 : 30;
  // Pausing an old page just before the query key changes would disable
  // fetching the new key and leave the timeline stuck in its loading state.
  const search = useDebounced(q);
  const scope = useDebounced(container);
  const filtersPending = q.trim() !== search || container.trim() !== scope;
  const query = useResource<Page<Telemetry>>(
    processes ? "processes" : "events",
    {
      q: search,
      container: scope,
      host,
      type,
      outcome,
      sort,
      offset,
      limit: size,
    },
    { paused: !!frozen },
  );
  function reset() {
    freeze(undefined);
    setOffset(0);
  }
  useRangeChange(reset);
  const filtered = !!(q || type || outcome || host || container);
  return (
    <>
      <div className="filter">
        <SearchBox
          placeholder="Process, PID or endpoint"
          value={q}
          onChange={(v) => {
            reset();
            setQ(v);
          }}
        />
        <HostFilter
          value={host}
          onChange={(v) => {
            reset();
            setHost(v);
          }}
        />
        {!processes && (
          <Field
            value={type}
            onChange={(v) => {
              reset();
              setType(v);
              // Only connection attempts have an outcome to filter by.
              if (v && v !== "connect") setOutcome("");
            }}
            label="Event type"
            options={[
              ["", "All events"],
              ["connect", "Connect"],
              ["outcome", "Outcome"],
              ["exec", "Exec"],
              ["fork", "Fork"],
              ["exit", "Exit"],
            ]}
          />
        )}
        {!processes && (
          <Field
            value={outcome}
            onChange={(v) => {
              reset();
              setOutcome(v);
              if (v) setType("connect");
            }}
            label="Outcome"
            options={outcomeOptions}
          />
        )}
        <input
          aria-label="Container"
          placeholder="Container ID"
          value={container}
          onChange={(e) => {
            reset();
            setContainer(e.target.value);
          }}
        />
        <ClearFilters
          active={filtered}
          onClear={() => {
            reset();
            setQ("");
            setType("");
            setOutcome("");
            setHost("");
            setContainer("");
          }}
        />
        {processes ? (
          <button
            aria-pressed={tree}
            onClick={() => {
              reset();
              setTree(!tree);
            }}
          >
            Process tree
          </button>
        ) : (
          <button
            aria-pressed={!!frozen}
            disabled={!frozen && (filtersPending || !query.data)}
            onClick={() => freeze(frozen ? undefined : query.data)}
          >
            {frozen ? (
              <>
                <Play size={14} />
                Resume
              </>
            ) : (
              <>
                <Pause size={14} />
                Pause
              </>
            )}
          </button>
        )}
      </div>
      <Panel
        title={processes ? "Observed processes" : "Event timeline"}
        action={
          <button onClick={() => setRelative(!relative)}>
            {relative ? "Show UTC" : "Show relative"}
          </button>
        }
      >
        {processes && (
          <p className="note">
            {tree ? "Tree uses parent IDs in this page only. " : ""}Latest
            observation per host and PID. PID reuse and missing exits can affect
            attribution.
          </p>
        )}
        <Result query={query}>
          {(current) => {
            const data = frozen ?? current;
            const rows = tree
              ? treeOrder(data.items)
              : data.items.map((event) => ({ event, depth: 0 }));
            return (
              <>
                {rows.length ? (
                  <div className="scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>
                            <button
                              className="plain"
                              onClick={() => {
                                reset();
                                setSort(sort === "desc" ? "asc" : "desc");
                              }}
                            >
                              Time{" "}
                              {sort === "desc" ? (
                                <ArrowDown size={13} />
                              ) : (
                                <ArrowUp size={13} />
                              )}
                            </button>
                          </th>
                          <th>{processes ? "Last event" : "Event"}</th>
                          <th>Process</th>
                          <th>PID</th>
                          {processes && <th>Parent PID</th>}
                          <th>Host</th>
                          <th>Container</th>
                          <th>Destination</th>
                          {!processes && <th>Outcome</th>}
                        </tr>
                      </thead>
                      <tbody>
                        {rows.map(({ event: e, depth }) => (
                          <tr
                            key={e.agent + ":" + e.id}
                            onClick={() => select(e)}
                          >
                            <td title={absolute(e.timestamp)}>
                              {relative
                                ? age(e.timestamp)
                                : absolute(e.timestamp)}
                            </td>
                            <td>
                              <span className={"type " + e.type}>{e.type}</span>
                            </td>
                            <td>
                              <div
                                style={{
                                  paddingLeft: Math.min(depth, 12) * 14,
                                }}
                              >
                                {depth > 0 && <CornerDownRight size={13} />}{" "}
                                <OpenItem onClick={() => select(e)}>
                                  {e.process || "Unknown"}
                                </OpenItem>
                              </div>
                            </td>
                            <td>{e.pid}</td>
                            {processes && <td>{e.ppid ?? "—"}</td>}
                            <td>{e.host}</td>
                            <td>{e.container || "—"}</td>
                            <td>{endpoint(e.dst, e.dport)}</td>
                            {!processes && <td>{outcomeText(e) ?? "—"}</td>}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <Empty filtered={filtered} />
                )}
                <Pager
                  size={size}
                  page={data}
                  offset={offset}
                  setOffset={(v) => {
                    freeze(undefined);
                    setOffset(v);
                  }}
                />
              </>
            );
          }}
        </Result>
      </Panel>
      {selected && (
        <Dialog
          title={processes ? "Process details" : "Event details"}
          onClose={() => select(undefined)}
        >
          {processes ? (
            <ProcessDetail event={selected} />
          ) : (
            <EventFacts event={selected} />
          )}
        </Dialog>
      )}
    </>
  );
}
export function Agents() {
  const [offset, setOffset] = useState(0);
  const q = useResource<Page<Agent>>(
    "agents",
    { offset, limit: 30, sort: "asc" },
    { range: false },
  );
  const [selected, select] = useState<string>();
  const a = q.data?.items.find((i) => i.agent === selected);
  return (
    <Panel
      title="Agent inventory"
      action={q.data && <span>{count(q.data.total)} registered</span>}
    >
      <Result query={q}>
        {(data) =>
          data.items.length ? (
            <>
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Host</th>
                      <th>Agent</th>
                      <th>Status</th>
                      <th>Version</th>
                      <th>Observed</th>
                      <th>Dropped</th>
                      <th>Queue</th>
                      <th>Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((i) => (
                      <tr key={i.agent} onClick={() => select(i.agent)}>
                        <td>
                          <Server size={15} />{" "}
                          <OpenItem onClick={() => select(i.agent)}>
                            {i.host}
                          </OpenItem>
                        </td>
                        <td>{i.agent}</td>
                        <td>
                          <span
                            className={"status " + (i.online ? "online" : "")}
                          >
                            <i />
                            {i.online ? "Online" : "Offline"}
                          </span>
                        </td>
                        <td>{i.version}</td>
                        <td>{count(i.observed)}</td>
                        <td className={i.dropped ? "alarm" : ""}>
                          {count(i.dropped)}
                        </td>
                        <td>
                          {count(i.queued)} / {count(i.capacity)}
                        </td>
                        <td title={absolute(i.lastSeen)}>{age(i.lastSeen)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager page={data} offset={offset} setOffset={setOffset} />
            </>
          ) : (
            <Empty message="No agents registered" />
          )
        }
      </Result>
      {a && (
        <Dialog title={a.host} onClose={() => select(undefined)}>
          {!a.online && (
            <div className="warning">
              Heartbeat overdue. Check the service and its network path.
            </div>
          )}
          {a.dropped > 0 && (
            <div className="warning">
              Agent reports event loss. Review queue pressure and backend
              availability.
            </div>
          )}
          <Facts
            items={{
              Agent: a.agent,
              Host: a.host,
              Version: a.version,
              Capabilities: a.capabilities?.join(", "),
              Status: a.online ? "Online" : "Offline",
              "Last seen": absolute(a.lastSeen),
              Uptime: count(a.uptime) + " seconds",
              Observed: count(a.observed),
              Transmitted: count(a.transmitted),
              Dropped: count(a.dropped),
              Queued: a.queued,
              Capacity: a.capacity,
            }}
          />
        </Dialog>
      )}
    </Panel>
  );
}

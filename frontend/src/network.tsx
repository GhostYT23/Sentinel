import {
  ReactFlow,
  Background,
  Controls,
  Position,
  MarkerType,
  type Node,
  type Edge,
} from "@xyflow/react";
import "@xyflow/react/style.css";
import { Server, Globe, Box } from "lucide-react";
import { useState, useMemo, useContext, type KeyboardEvent } from "react";
import { useResource, RangeContext, type Page, type Telemetry } from "./api";
import { HostFilter } from "./explore";
import { type Group, organize, tally, noneEstablished } from "./graph";
import {
  Dialog,
  Field,
  Result,
  Panel,
  Empty,
  SearchBox,
  EventFacts,
  absolute,
  count,
  outcomes,
  outcomeText,
  useDebounced,
  ClearFilters,
} from "./ui";
import "./network.css";

function summary(events: Telemetry[]) {
  const counts = tally(events);
  return (Object.keys(outcomes) as (keyof typeof outcomes)[])
    .map((k) => count(counts[k]) + " " + outcomes[k].toLowerCase())
    .join(" · ");
}
function layout(events: Telemetry[]) {
  const { columns, links, shown } = organize(events);
  const nodes: Node[] = [];
  const max = Math.max(...columns.map((c) => c.length));
  columns.forEach((column, i) =>
    column.forEach((item, index) => {
      const Icon = [Server, Box, Globe][i];
      const y = (((max + 1) * (index + 1)) / (column.length + 1) - 1) * 76;
      nodes.push({
        id: encodeURIComponent(item.key),
        position: { x: i * 455, y },
        targetPosition: Position.Left,
        sourcePosition: Position.Right,
        type: i === 0 ? "input" : i === 2 ? "output" : "default",
        className: "group-" + i,
        ariaLabel: item.label + ", " + item.detail,
        data: {
          item,
          label: (
            <div className="network-node">
              <Icon size={20} />
              <div>
                <b>{item.label}</b>
                <small>{item.detail}</small>
              </div>
            </div>
          ),
        },
      });
    }),
  );
  const edges: Edge[] = links.map((item) => {
    const color = item.from[0] === "h" ? "#598ef3" : "#3ebaac";
    const n = item.events.length;
    const dashed = noneEstablished(item.events);
    return {
      id: encodeURIComponent(item.key),
      source: encodeURIComponent(item.from),
      target: encodeURIComponent(item.to),
      data: { item },
      ariaLabel:
        item.label + ", " + n + " connections, " + summary(item.events),
      style: {
        stroke: color,
        strokeWidth: 1 + Math.log2(n) / 2,
        strokeDasharray: dashed ? "7 5" : undefined,
      },
      markerEnd: { type: MarkerType.ArrowClosed, color },
      label: dashed ? n + " · none established" : String(n),
      labelStyle: { fill: "#dee8fb", fontWeight: 600, fontSize: 14 },
      labelBgStyle: { fill: "#1b2636", stroke: "#334258" },
      labelBgBorderRadius: 5,
      labelBgPadding: [7, 4],
    };
  });
  return { nodes, edges, shown };
}
function Selection({ group, onClose }: { group: Group; onClose: () => void }) {
  const [index, setIndex] = useState(0);
  return (
    <Dialog title="Connection inspector" onClose={onClose}>
      <h2>{group.label}</h2>
      <p>
        {group.detail} · {count(group.events.length)} observations
      </p>
      <p>{summary(group.events)}</p>
      <Field
        label="Observation"
        value={String(index)}
        options={group.events.map(
          (e, i) =>
            [
              String(i),
              [absolute(e.timestamp), e.process, outcomeText(e)].join(" · "),
            ] as [string, string],
        )}
        onChange={(v) => setIndex(+v)}
      />
      <EventFacts event={group.events[index]} />
    </Dialog>
  );
}
function MapCanvas({ data }: { data: Page<Telemetry> }) {
  const { nodes, edges, shown } = useMemo(
    () => layout(data.items),
    [data.items],
  );
  const [active, select] = useState<Group>();
  const inspect = (item: Node | Edge) => select(item.data?.item as Group);
  // React Flow only changes its own selection on these keys.
  function onKeyDown(e: KeyboardEvent) {
    if (e.key !== "Enter" && e.key !== " ") return;
    const id = (e.target as Element).getAttribute("data-id");
    const item = [...nodes, ...edges].find((i) => i.id === id);
    if (!item) return;
    e.preventDefault();
    inspect(item);
  }
  if (!shown)
    return <Empty message="No connections observed for these filters" />;
  return (
    <>
      <div className="map-stats">
        <span>Hosts</span>
        <span>Processes & containers</span>
        <span>TCP destinations</span>
      </div>
      <div className="network-map" onKeyDown={onKeyDown}>
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          fitViewOptions={{ padding: "3%", maxZoom: 1.3 }}
          nodesConnectable={false}
          nodesDraggable={false}
          deleteKeyCode={null}
          minZoom={0.12}
          maxZoom={3}
          onNodeClick={(_, n) => inspect(n)}
          onEdgeClick={(_, e) => inspect(e)}
        >
          <Background color="#343f52" gap={20} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <div className="map-footer">
        <Field
          label="Inspect path"
          value=""
          options={[
            ["", "Inspect a link…"],
            ...edges.map((e, i) => {
              const { label, events } = e.data?.item as Group;
              const note = noneEstablished(events) ? " (none established)" : "";
              return [String(i), label + note] as [string, string];
            }),
          ]}
          onChange={(v) => {
            if (v) inspect(edges[Number(v)]);
          }}
        />
        <p className="note">
          Showing {count(shown)} of {count(data.total)} connections. Limited to
          the latest 500 records and 12 nodes per column. Select a node or link
          to inspect its observations. A dashed link has settled attempts and
          none was established.
        </p>
      </div>
      {active && <Selection group={active} onClose={() => select(undefined)} />}
    </>
  );
}
export default function NetworkMap() {
  const [q, setQ] = useState("");
  const [host, setHost] = useState("");
  const [container, setContainer] = useState("");
  const params = {
    q: useDebounced(q),
    host,
    container: useDebounced(container),
    limit: 500,
  };
  const query = useResource<Page<Telemetry>>("connections", params);
  const range = useContext(RangeContext);
  return (
    <>
      <div className="filter">
        <SearchBox
          placeholder="Process, PID or endpoint"
          value={q}
          onChange={setQ}
        />
        <HostFilter value={host} onChange={setHost} />
        <input
          aria-label="Container"
          placeholder="Container ID"
          value={container}
          onChange={(e) => setContainer(e.target.value)}
        />
        <ClearFilters
          active={!!(q || host || container)}
          onClear={() => {
            setQ("");
            setHost("");
            setContainer("");
          }}
        />
      </div>
      <Panel title="Observed paths">
        <Result query={query}>
          {(data) => (
            <MapCanvas key={JSON.stringify([range, params])} data={data} />
          )}
        </Result>
      </Panel>
    </>
  );
}

import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Check, Plus } from "lucide-react";
import {
  type Detection,
  type Page,
  type Rule,
  useResource,
  useWrite,
  useAdmin,
  useRangeChange,
} from "./api";
import { HostFilter, Timeline } from "./explore";
import {
  Panel,
  Field,
  Dialog,
  Pager,
  Severity,
  OpenItem,
  Result,
  ErrorBox,
  Empty,
  EventFacts,
  Facts,
  endpoint,
  absolute,
  age,
  title,
  linked,
  useDebounced,
  SearchBox,
  ClearFilters,
} from "./ui";
const severities = ["critical", "high", "medium", "low"].map(
  (level) => [level, title(level)] as [string, string],
);
function Investigation({
  d,
  onClose,
  onAcknowledge,
}: {
  d: Detection;
  onClose: () => void;
  onAcknowledge: () => void;
}) {
  const admin = useAdmin();
  const ack = useWrite<object>(
    "detections/" + encodeURIComponent(d.id) + "/ack",
    "POST",
    onAcknowledge,
  );
  const e = d.event;
  return (
    <Dialog title="Detection details" onClose={onClose}>
      <div className="line">
        <Severity level={d.rule.severity} />
        {title(d.status)}
      </div>
      <h2>{d.rule.name}</h2>
      <p>{d.rule.description}</p>
      <Facts
        items={{
          Detected: absolute(d.timestamp),
          Rule: d.rule.id + " · v" + d.rule.version,
          Condition: d.rule.kind + " = " + d.rule.value,
          Rationale: d.rule.rationale,
          "False positives": d.rule.falsePositives,
          Investigation: d.rule.investigation,
        }}
      />
      {admin && d.status === "open" && (
        <button
          className="primary"
          disabled={ack.isPending}
          onClick={() => ack.mutate({})}
        >
          <Check size={16} />
          Acknowledge
        </button>
      )}
      <ErrorBox error={ack.error} />
      <EventFacts event={e} />
      <h3>Investigation timeline</h3>
      <Timeline trigger={e} />
    </Dialog>
  );
}
export function Detections({ compact = false }: { compact?: boolean }) {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState(() =>
    compact ? "" : linked("status", ["open", "acknowledged"]),
  );
  const [text, setText] = useState("");
  const [host, setHost] = useState("");
  const [notice, notify] = useState("");
  const filtered = !!(severity || status || text || host);
  const [offset, setOffset] = useState(0);
  const [selected, select] = useState<Detection>();
  useRangeChange(() => setOffset(0));
  const q = useResource<Page<Detection>>("detections", {
    severity,
    status,
    q: useDebounced(text),
    host,
    offset,
    limit: compact ? 5 : 30,
  });
  return (
    <>
      {!compact && (
        <div className="filter">
          <SearchBox
            placeholder="Rule, process or endpoint"
            value={text}
            onChange={(v) => {
              setText(v);
              setOffset(0);
            }}
          />
          <HostFilter
            value={host}
            onChange={(v) => {
              setHost(v);
              setOffset(0);
            }}
          />
          <Field
            label="Severity"
            value={severity}
            options={[["", "All severities"], ...severities]}
            onChange={(v) => {
              setSeverity(v);
              setOffset(0);
            }}
          />
          <Field
            label="Status"
            value={status}
            options={[
              ["", "All statuses"],
              ["open", "Open"],
              ["acknowledged", "Acknowledged"],
            ]}
            onChange={(v) => {
              setStatus(v);
              setOffset(0);
            }}
          />
          <ClearFilters
            active={filtered}
            onClear={() => {
              setSeverity("");
              setStatus("");
              setText("");
              setHost("");
              setOffset(0);
            }}
          />
        </div>
      )}
      <p role="status" className="note">
        {notice}
      </p>
      <Result query={q}>
        {(data) => (
          <>
            {data.items.length ? (
              <div className="scroll">
                <table className="detection-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Detection</th>
                      <th>Host</th>
                      {!compact && (
                        <>
                          <th>Process</th>
                          <th>Endpoint</th>
                        </>
                      )}
                      <th>Status</th>
                      <th>Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((d) => (
                      <tr key={d.id} onClick={() => select(d)}>
                        <td>
                          <Severity level={d.rule.severity} />
                        </td>
                        <td>
                          <OpenItem onClick={() => select(d)}>
                            {d.rule.name}
                          </OpenItem>
                        </td>
                        <td>{d.event.host}</td>
                        {!compact && (
                          <>
                            <td>{d.event.process}</td>
                            <td>{endpoint(d.event.dst, d.event.dport)}</td>
                          </>
                        )}
                        <td>{title(d.status)}</td>
                        <td title={absolute(d.timestamp)}>
                          {age(d.timestamp)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty
                filtered={filtered}
                message={
                  filtered ? undefined : "No detections in this time range"
                }
              />
            )}
            {!compact && (
              <Pager page={data} offset={offset} setOffset={setOffset} />
            )}
          </>
        )}
      </Result>
      {selected && (
        <Investigation
          d={selected}
          onClose={() => select(undefined)}
          onAcknowledge={() => {
            notify(
              "Acknowledged: " +
                selected.rule.name +
                " on " +
                selected.event.host,
            );
            select(undefined);
          }}
        />
      )}
    </>
  );
}
export function Security() {
  return (
    <Panel title="Detection history">
      <Detections />
    </Panel>
  );
}
const blank: Rule = {
  id: "",
  name: "",
  kind: "destination",
  value: "",
  description: "",
  rationale: "",
  falsePositives: "",
  investigation: "",
  version: 0,
  severity: "medium",
  enabled: true,
};
const kinds = {
  destination: "Destination IP",
  process: "Process name",
  burst: "Connections per PID in 60s",
};
const conditionHints = {
  destination: "One IPv4 or IPv6 address, without a port or range.",
  process: "Exact name, case-sensitive. Linux reports at most 15 characters.",
  burst: "A whole number from 2 to 500.",
};
function Input({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: (hintID?: string) => ReactNode;
}) {
  const id = useId();
  return (
    <div>
      <label>
        {label}
        {children(hint && id)}
      </label>
      {hint && <small id={id}>{hint}</small>}
    </div>
  );
}
function Editor({ initial, onClose }: { initial: Rule; onClose: () => void }) {
  const [rule, edit] = useState(initial);
  const save = useWrite<Rule>(
    "rules/" + encodeURIComponent(rule.id),
    "PUT",
    onClose,
  );
  const admin = useAdmin();
  const failure = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (save.error) failure.current?.scrollIntoView({ block: "nearest" });
  }, [save.error]);
  const unsaved = Object.entries(rule).some(
    ([field, value]) => value !== initial[field as keyof Rule],
  );
  return (
    <Dialog
      title={
        initial.version
          ? "Rule details · v" + initial.version
          : "New detection rule"
      }
      unsaved={unsaved}
      onClose={onClose}
    >
      <form
        className="editor"
        onSubmit={(e) => {
          e.preventDefault();
          if (admin) save.mutate({ ...rule, value: rule.value.trim() });
        }}
      >
        <fieldset disabled={!admin || save.isPending}>
          <Input
            label="Rule ID"
            hint={
              initial.version
                ? undefined
                : "Letters, digits, dots, dashes and underscores. It cannot change later."
            }
          >
            {(hint) => (
              <input
                maxLength={64}
                required
                pattern="[a-zA-Z0-9._\-]+"
                aria-describedby={hint}
                readOnly={!!initial.version}
                value={rule.id}
                onChange={(e) => edit({ ...rule, id: e.target.value })}
              />
            )}
          </Input>
          <label>
            Name
            <input
              required
              maxLength={96}
              value={rule.name}
              onChange={(e) => edit({ ...rule, name: e.target.value })}
            />
          </label>
          <label>
            Severity
            <Field
              label="Rule severity"
              value={rule.severity}
              options={severities}
              onChange={(severity) =>
                edit({ ...rule, severity: severity as Rule["severity"] })
              }
            />
          </label>
          <label>
            Condition on connect events
            <Field
              label="Condition"
              options={Object.entries(kinds)}
              value={rule.kind}
              onChange={(kind) =>
                edit({ ...rule, kind: kind as Rule["kind"], value: "" })
              }
            />
          </label>
          <Input label={kinds[rule.kind]} hint={conditionHints[rule.kind]}>
            {(hint) => (
              <input
                required
                type={rule.kind === "burst" ? "number" : "text"}
                min={2}
                max={500}
                maxLength={64}
                aria-describedby={hint}
                value={rule.value}
                onChange={(e) => edit({ ...rule, value: e.target.value })}
              />
            )}
          </Input>
          {(
            [
              ["description", "Description"],
              ["rationale", "Rationale"],
              ["falsePositives", "Known false positives"],
              ["investigation", "Recommended investigation"],
            ] as const
          ).map(([field, label]) => (
            <label key={field}>
              {label}
              <textarea
                value={rule[field]}
                rows={2}
                required
                maxLength={512}
                onChange={(e) => edit({ ...rule, [field]: e.target.value })}
              />
            </label>
          ))}
          <label className="line">
            <input
              type="checkbox"
              checked={rule.enabled}
              onChange={(e) => edit({ ...rule, enabled: e.target.checked })}
            />
            Enabled
          </label>
          {admin && (
            <>
              <div ref={failure}>
                <ErrorBox error={save.error} />
              </div>
              <button className="primary">Save rule</button>
            </>
          )}
        </fieldset>
      </form>
    </Dialog>
  );
}
export function Rules() {
  const [offset, setOffset] = useState(0);
  const [selected, select] = useState<Rule>();
  const q = useResource<Page<Rule>>(
    "rules",
    { offset, limit: 30, sort: "asc" },
    { range: false },
  );
  const admin = useAdmin();
  return (
    <Panel
      title="Connection policies"
      action={
        admin && (
          <button className="primary" onClick={() => select(blank)}>
            <Plus size={16} />
            New rule
          </button>
        )
      }
    >
      <Result query={q}>
        {(data) =>
          data.items.length ? (
            <>
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Severity</th>
                      <th>Condition</th>
                      <th>Value</th>
                      <th>Version</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((r) => (
                      <tr key={r.id} onClick={() => select(r)}>
                        <td>
                          <OpenItem onClick={() => select(r)}>
                            {r.name}
                          </OpenItem>
                        </td>
                        <td>
                          <Severity level={r.severity} />
                        </td>
                        <td>{kinds[r.kind]}</td>
                        <td>{r.value}</td>
                        <td>v{r.version}</td>
                        <td>
                          <span
                            className={"status " + (r.enabled ? "online" : "")}
                          >
                            <i />
                            {r.enabled ? "Enabled" : "Disabled"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager page={data} offset={offset} setOffset={setOffset} />
            </>
          ) : (
            <Empty message="No detection rules configured" />
          )
        }
      </Result>
      {selected && (
        <Editor initial={selected} onClose={() => select(undefined)} />
      )}
    </Panel>
  );
}

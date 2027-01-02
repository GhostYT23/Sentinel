import { useState } from "react";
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
import { Activity } from "./explore";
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
} from "./ui";
const levels = ["critical", "high", "medium", "low"];
function Investigation({ d, onClose }: { d: Detection; onClose: () => void }) {
  const admin = useAdmin();
  const ack = useWrite<object>(
    "detections/" + encodeURIComponent(d.id) + "/ack",
    "POST",
    onClose,
  );
  const e = d.event;
  return (
    <Dialog title="Detection details" onClose={onClose}>
      <div className="line">
        <Severity level={d.rule.severity} />
        {d.status}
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
      <p>
        First 30 host events within a minute of the observation on either side.
      </p>
      <Activity
        all
        params={{
          host: e.host,
          since: e.timestamp - 60000,
          until: e.timestamp + 60000,
          sort: "asc",
        }}
      />
    </Dialog>
  );
}
export function Detections({ compact = false }: { compact?: boolean }) {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, select] = useState<Detection>();
  useRangeChange(() => setOffset(0));
  const q = useResource<Page<Detection>>("detections", {
    severity,
    status,
    offset,
    limit: compact ? 5 : 30,
  });
  return (
    <>
      {!compact && (
        <div className="filter">
          <Field
            label="Severity"
            value={severity}
            options={[
              ["", "All severities"],
              ...levels.map((l) => [l, l] as [string, string]),
            ]}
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
        </div>
      )}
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
                          <th>Status</th>
                        </>
                      )}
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
                            <td>{d.status}</td>
                          </>
                        )}
                        <td title={absolute(d.timestamp)}>
                          {age(d.timestamp)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty message="No matching detections" />
            )}
            {!compact && (
              <Pager page={data} offset={offset} setOffset={setOffset} />
            )}
          </>
        )}
      </Result>
      {selected && (
        <Investigation d={selected} onClose={() => select(undefined)} />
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
function Editor({ initial, onClose }: { initial: Rule; onClose: () => void }) {
  const [rule, edit] = useState(initial);
  const save = useWrite<Rule>(
    "rules/" + encodeURIComponent(rule.id),
    "PUT",
    onClose,
  );
  const admin = useAdmin();
  const valid =
    rule.id !== "." &&
    rule.id !== ".." &&
    Object.values(rule).every((v) => typeof v !== "string" || v.trim().length);
  return (
    <Dialog
      title={
        initial.version
          ? "Rule details · v" + initial.version
          : "New detection rule"
      }
      onClose={onClose}
    >
      <form
        className="editor"
        onSubmit={(e) => {
          e.preventDefault();
          if (admin && valid) save.mutate(rule);
        }}
      >
        <fieldset disabled={!admin || save.isPending}>
          <label>
            Rule ID
            <input
              maxLength={64}
              required
              pattern="[a-zA-Z0-9._\-]+"
              readOnly={!!initial.version}
              value={rule.id}
              onChange={(e) => edit({ ...rule, id: e.target.value })}
            />
          </label>
          <label>
            Name
            <input
              required
              value={rule.name}
              onChange={(e) => edit({ ...rule, name: e.target.value })}
            />
          </label>
          <label>
            Severity
            <Field
              label="Rule severity"
              value={rule.severity}
              options={levels}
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
          <label>
            {kinds[rule.kind]}
            <input
              required
              type={rule.kind === "burst" ? "number" : "text"}
              min={2}
              max={500}
              value={rule.value}
              onChange={(e) => edit({ ...rule, value: e.target.value })}
            />
          </label>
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
            <button className="primary" disabled={!valid}>
              Save rule
            </button>
          )}
        </fieldset>
        <ErrorBox error={save.error} />
      </form>
    </Dialog>
  );
}
export function Rules() {
  const [offset, setOffset] = useState(0);
  const [selected, select] = useState<Rule>();
  const q = useResource<Page<Rule>>(
    "rules",
    { offset, limit: 30 },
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

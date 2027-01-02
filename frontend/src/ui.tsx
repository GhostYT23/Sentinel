import {
  ChevronLeft,
  ChevronRight,
  Search,
  X,
  Inbox,
  AlertCircle,
  ArrowUpRight,
} from "lucide-react";
import {
  type ReactNode,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import type { Telemetry, Page } from "./api";
import type { UseQueryResult } from "@tanstack/react-query";

export const count = (n: number) => n.toLocaleString("en-US");
export const title = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
export const clock = (ts: number) => new Date(ts).toISOString().slice(11, 19);
export const absolute = (ts: number) =>
  new Date(ts).toISOString().replace("T", " ").replace("Z", " UTC");
export function age(ms: number) {
  if (!ms) return "Unknown";
  const diff = (Date.now() - ms) / 1000;
  if (diff < 0) return clock(ms);
  if (diff < 60) return Math.floor(diff) + "s ago";
  if (diff < 3600) return Math.floor(diff / 60) + "m ago";
  if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
  return Math.floor(diff / 86400) + "d ago";
}
export function endpoint(ip: string, port: number) {
  return ip
    ? (ip.includes(":") ? "[" + ip + "]" : ip) + (port ? ":" + port : "")
    : "—";
}
export const outcomes = {
  established: "Established",
  closed: "Closed before established",
  pending: "Pending or not observed",
};
// A connect carries its outcome; an outcome record reports it as a TCP state.
// Anything unrecognised is pending, never success.
export function outcomeOf(e: Telemetry): keyof typeof outcomes | undefined {
  if (e.type === "connect")
    return e.outcome === "established" || e.outcome === "closed"
      ? e.outcome
      : "pending";
  if (e.type !== "outcome") return;
  if (e.state === "ESTABLISHED") return "established";
  return e.state === "CLOSE" ? "closed" : "pending";
}
export const outcomeOptions: [string, string][] = [
  ["", "All outcomes"],
  ...Object.entries(outcomes),
];
// Reads a filter that a link passed after the page, as in #events?outcome=closed.
export function linked(name: string, allowed: string[]) {
  const value = new URLSearchParams(location.hash.split("?")[1]).get(name);
  return value && allowed.includes(value) ? value : "";
}
export function outcomeText(e: Telemetry) {
  const outcome = outcomeOf(e);
  return outcome && outcomes[outcome];
}
export function Panel({
  title,
  action,
  children,
  className = "",
}: {
  title: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={"panel " + className}>
      <div className="panel-title">
        <h2>{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}
export function Field({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: string[] | [string, string][];
}) {
  return (
    <select
      value={value}
      aria-label={label}
      onChange={(e) => onChange(e.target.value)}
    >
      {options.map((opt) =>
        Array.isArray(opt) ? (
          <option key={opt[0]} value={opt[0]}>
            {opt[1]}
          </option>
        ) : (
          <option key={opt} value={opt}>
            {opt}
          </option>
        ),
      )}
    </select>
  );
}
export function SearchBox({
  placeholder,
  value,
  onChange,
}: {
  placeholder: string;
  value: string;
  onChange: (s: string) => void;
}) {
  return (
    <label className="search">
      <Search size={16} />
      <input
        aria-label={placeholder}
        placeholder={placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        type="search"
      />
    </label>
  );
}
export function ClearFilters({
  active,
  onClear,
}: {
  active: boolean;
  onClear: () => void;
}) {
  return active ? <button onClick={onClear}>Clear filters</button> : null;
}
export function useDebounced(value: string) {
  const [query, setQuery] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setQuery(value.trim()), 240);
    return () => clearTimeout(t);
  }, [value]);
  return query;
}
export function Dialog({
  title,
  children,
  onClose,
  unsaved = false,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  unsaved?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const pressed = useRef(false);
  const [asking, ask] = useState(false);
  // A layout effect closes the element while it is still in the document,
  // so the browser can return the focus to the control that opened it.
  useLayoutEffect(() => {
    const el = ref.current!;
    el.showModal();
    return () => el.close();
  }, []);
  function leave() {
    if (unsaved) ask(true);
    else onClose();
  }
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        leave();
      }}
      onClose={() => {
        // Browsers ignore a second cancelled Escape and close anyway.
        if (!ref.current || ref.current.open) return;
        if (unsaved) ref.current.showModal();
        leave();
      }}
      onPointerDown={(e) => {
        pressed.current = e.target === ref.current;
      }}
      onClick={(e) => {
        // A text selection can start inside the sheet and end on the backdrop.
        if (e.target === ref.current && pressed.current) leave();
      }}
    >
      <div className="sheet">
        <div className="sheet-title">
          <h2>{title}</h2>
          <button aria-label="Close" className="icon" onClick={leave}>
            <X size={18} />
          </button>
          {asking && (
            <div role="alert" className="warning">
              <span>Discard your unsaved changes?</span>
              <button type="button" autoFocus onClick={() => ask(false)}>
                Keep editing
              </button>
              <button type="button" onClick={onClose}>
                Discard
              </button>
            </div>
          )}
        </div>
        <div className="sheet-content">{children}</div>
      </div>
    </dialog>
  );
}
export function ErrorBox({
  error,
  updated,
  retry,
}: {
  error: Error | null;
  updated?: number;
  retry?: () => void;
}) {
  return error ? (
    <div role="alert" className="warning">
      <AlertCircle size={16} />
      <span>
        {title(error.message)}
        {!!updated && ". Showing data from " + clock(updated) + " UTC."}
      </span>
      {retry && <button onClick={retry}>Retry</button>}
    </div>
  ) : null;
}
export function Empty({
  filtered = false,
  message = filtered
    ? "No records match these filters"
    : "No records in this time range",
}: {
  filtered?: boolean;
  message?: string;
}) {
  return (
    <div className="empty">
      <Inbox size={24} />
      {message}
    </div>
  );
}
export function Result<T>({
  query,
  children,
}: {
  query: UseQueryResult<T>;
  children: (data: T) => ReactNode;
}) {
  if (query.isPending)
    return <div aria-label="Loading" role="status" className="skeleton" />;
  return (
    <>
      <ErrorBox
        error={query.error}
        updated={query.dataUpdatedAt}
        retry={() => void query.refetch()}
      />
      {query.data !== undefined && children(query.data)}
    </>
  );
}
export function Pager<T>({
  page,
  offset,
  setOffset,
  size = 30,
}: {
  page: Page<T>;
  offset: number;
  setOffset: (n: number) => void;
  size?: number;
}) {
  if (page.total <= size && !offset) return null;
  return (
    <div className="pager">
      {page.items.length
        ? count(offset + 1) + "–" + count(offset + page.items.length)
        : "0"}{" "}
      of {count(page.total)}
      <button
        aria-label="Previous page"
        className="icon"
        disabled={!offset}
        onClick={() => setOffset(Math.max(0, offset - size))}
      >
        <ChevronLeft size={16} />
      </button>
      <button
        aria-label="Next page"
        className="icon"
        disabled={offset + size >= page.total}
        onClick={() => setOffset(offset + size)}
      >
        <ChevronRight size={16} />
      </button>
    </div>
  );
}
export function Facts({ items }: { items: Record<string, ReactNode> }) {
  return (
    <dl>
      {Object.entries(items).map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v === "" || v == null ? "—" : v}</dd>
        </div>
      ))}
    </dl>
  );
}
export function EventFacts({ event: e }: { event: Telemetry }) {
  return (
    <>
      <h3>Event metadata</h3>
      <Facts
        items={{
          "Event ID": e.id,
          Time: absolute(e.timestamp),
          Type: title(e.type),
          Host: e.host,
          Agent: e.agent,
          Process: e.process,
          PID: e.pid,
          "Parent PID": e.ppid,
          Container: e.container,
        }}
      />
      {outcomeOf(e) && (
        <>
          <h3>Connection</h3>
          <Facts
            items={{
              Source: endpoint(e.src, e.sport),
              Destination: endpoint(e.dst, e.dport),
              Protocol: e.protocol,
              [e.type === "connect" ? "State at the attempt" : "State"]:
                e.state,
              Outcome: outcomeText(e),
              ...(e.type === "outcome" && { "Attempt event ID": e.attempt }),
            }}
          />
        </>
      )}
    </>
  );
}
export function OpenItem({
  children,
  onClick,
}: {
  children: ReactNode;
  onClick: () => void;
}) {
  return (
    <button className="item-link" onClick={onClick}>
      {children}
      <ArrowUpRight size={14} />
    </button>
  );
}
export function Severity({ level }: { level: string }) {
  return <span className={"severity " + level}>{level}</span>;
}

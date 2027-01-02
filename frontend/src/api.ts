import { QueryClient, useQuery, useMutation } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useState } from "react";

export type Session = { demo: boolean; role: "viewer" | "admin" | "anonymous" };
export type Telemetry = {
  id: string;
  type: string;
  timestamp: number;
  host: string;
  agent: string;
  pid: number;
  ppid: number | null;
  process: string;
  container: string;
  protocol: string;
  src: string;
  sport: number;
  dst: string;
  dport: number;
  state: string;
  attempt: string;
  outcome: "" | "established" | "closed";
};
export type Agent = {
  agent: string;
  host: string;
  version: string;
  capabilities: string[];
  observed: number;
  transmitted: number;
  dropped: number;
  queued: number;
  capacity: number;
  uptime: number;
  online: boolean;
  lastSeen: number;
};
export type Rule = {
  id: string;
  name: string;
  description: string;
  severity: "low" | "medium" | "high" | "critical";
  enabled: boolean;
  version: number;
  kind: "destination" | "process" | "burst";
  value: string;
  rationale: string;
  falsePositives: string;
  investigation: string;
};
export type Detection = {
  id: string;
  timestamp: number;
  status: "open" | "acknowledged";
  rule: Rule;
  event: Telemetry;
};
export type Bucket = {
  timestamp: number;
  connections: number;
  events: number;
  processes: number;
};
export type Metrics = {
  hosts: number;
  agents: number;
  processes: number;
  connections: number;
  detections: number;
  open: number;
  rate: number;
  events: number;
  failed: number;
  trend: Bucket[];
};
export type Page<T> = { items: T[]; total: number };
export type Params = Record<string, string | number | undefined>;
export const SessionContext = createContext<Session>({
  role: "anonymous",
  demo: false,
});
export const RangeContext = createContext(3600000);
// Filters outlive a change of the time range. A page number or a paused
// snapshot does not, so views drop it here.
export function useRangeChange(onChange: () => void) {
  const range = useContext(RangeContext);
  const [seen, setSeen] = useState(range);
  if (seen !== range) {
    setSeen(range);
    onChange();
  }
}
export function useAdmin() {
  return useContext(SessionContext).role === "admin";
}

export const client = new QueryClient({
  defaultOptions: { queries: { retry: 1, retryDelay: 800, gcTime: 60000 } },
});
export async function request<T>(
  path: string,
  method = "GET",
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch("/api/" + path, {
    method,
    signal,
    headers: body !== undefined ? { "Content-Type": "application/json" } : {},
    body: JSON.stringify(body),
    cache: "no-store",
  }).catch((err) => {
    // Browsers word a network failure differently, none of them usefully.
    throw err instanceof TypeError
      ? new Error("Cannot reach the Sentinel server")
      : err;
  });
  if (!response.ok) {
    if (response.status === 401 && path !== "session")
      void client.invalidateQueries({ queryKey: ["session"] });
    const err = await response.json().catch(() => ({}));
    throw new Error(
      err?.error || "Server unavailable (" + response.status + ")",
    );
  }
  if (method !== "GET") return {} as T;
  return await response.json();
}
export function useSession() {
  return useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) =>
      request<Session>("session", "GET", undefined, signal),
    refetchInterval: 30000,
  });
}
export function useResource<T>(
  name: string,
  params: Params = {},
  options: { range?: boolean; paused?: boolean } = {},
) {
  const window = useContext(RangeContext);
  const range = options.range === false ? 0 : window;
  return useQuery({
    queryKey: ["resource", name, params, range],
    queryFn: ({ signal }) => {
      const q = new URLSearchParams();
      if (range) q.set("since", String(Date.now() - range));
      Object.entries(params).forEach(([key, value]) => {
        if (value !== undefined && value !== "") q.set(key, String(value));
      });
      return request<T>(name + "?" + q, "GET", undefined, signal);
    },
    enabled: !options.paused,
    refetchInterval: 15000,
  });
}
export function useWrite<T>(
  path: string,
  method = "POST",
  onSuccess?: () => void,
) {
  return useMutation({
    gcTime: 0,
    mutationFn: (body: T) => request(path, method, body),
    onSuccess: () => {
      if (path === "session") client.removeQueries({ queryKey: ["resource"] });
      void client.invalidateQueries();
      onSuccess?.();
    },
  });
}
export function useStream() {
  const [state, setState] = useState("Connecting");
  useEffect(() => {
    let source: EventSource;
    let reconnect: ReturnType<typeof setTimeout>;
    let dirty = false;
    function start() {
      source = new EventSource("/api/stream");
      source.onopen = () => {
        setState("Connected");
        dirty = true;
      };
      source.onmessage = () => {
        dirty = true;
      };
      source.onerror = () => {
        source.close();
        setState("Reconnecting");
        reconnect = setTimeout(start, 5000);
        void client.invalidateQueries({ queryKey: ["session"] });
      };
    }
    start();
    const timer = setInterval(() => {
      if (dirty && document.visibilityState === "visible") {
        dirty = false;
        void client.invalidateQueries(
          { queryKey: ["resource"] },
          { cancelRefetch: false },
        );
      }
    }, 2000);
    return () => {
      source.close();
      clearInterval(timer);
      clearTimeout(reconnect);
    };
  }, []);
  return state;
}

import { StrictMode, Suspense, lazy, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { QueryClientProvider, useIsFetching } from "@tanstack/react-query";
import {
  LayoutDashboard,
  Network,
  Rows3,
  Workflow,
  ShieldAlert,
  Server,
  BookOpenCheck,
  Clock3,
  FlaskConical,
  LogOut,
  Menu,
  RefreshCw,
  X,
  PanelLeft,
  UserRound,
} from "lucide-react";
import "@fontsource-variable/inter";
import "./styles.css";
import {
  RangeContext,
  SessionContext,
  client,
  useSession,
  useStream,
  useWrite,
  type Session,
} from "./api";
import { ErrorBox, Field } from "./ui";
import { Overview } from "./overview";
import { Agents, Events, Processes } from "./explore";
import { Rules, Security } from "./security";
const NetworkMap = lazy(() => import("./network"));

const pages = [
  ["overview", "Overview", LayoutDashboard, Overview, "Monitor"],
  ["topology", "Network topology", Network, NetworkMap, ""],
  ["events", "Event explorer", Rows3, Events, ""],
  ["processes", "Processes", Workflow, Processes, ""],
  ["security", "Detections", ShieldAlert, Security, "Security"],
  ["rules", "Detection rules", BookOpenCheck, Rules, ""],
  ["agents", "Agents", Server, Agents, "Infrastructure"],
] as const;
function Brand() {
  return (
    <a className="brand" href="#overview">
      <img width={29} height={33} src="/mark.svg" alt="" />
      SENTINEL
    </a>
  );
}
function Login() {
  const login = useWrite<{ token: string }>("session");
  return (
    <main className="centered">
      <form
        className="login panel"
        onSubmit={(e) => {
          e.preventDefault();
          login.mutate({
            token: String(new FormData(e.currentTarget).get("token")),
          });
          e.currentTarget.reset();
        }}
      >
        <Brand />
        <h1>Sign in</h1>
        <label>
          Access token
          <input
            type="password"
            autoComplete="current-password"
            name="token"
            maxLength={1024}
            required
          />
        </label>
        <ErrorBox error={login.error} />
        <button className="primary" disabled={login.isPending}>
          Sign in
        </button>
      </form>
    </main>
  );
}
function Dashboard({ session }: { session: Session }) {
  const [hash, setHash] = useState(location.hash);
  const [range, setRange] = useState("3600000");
  const [mobile, setMobile] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [route] = hash.slice(1).split("?");
  const [id, title, , Page] =
    pages.find(([slug]) => slug === route) ?? pages[0];
  const stream = useStream();
  const logout = useWrite<undefined>("session", "DELETE");
  const fetching = useIsFetching({ queryKey: ["resource"] });
  useEffect(() => {
    const navigate = () => {
      setHash(location.hash);
      setMobile(false);
      window.scrollTo(0, 0);
    };
    const close = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMobile(false);
    };
    window.addEventListener("hashchange", navigate);
    window.addEventListener("keydown", close);
    return () => {
      window.removeEventListener("hashchange", navigate);
      window.removeEventListener("keydown", close);
    };
  }, []);
  useEffect(() => {
    document.title = title + " · Sentinel";
  }, [title]);
  const ranged = id !== "agents" && id !== "rules";
  return (
    <SessionContext value={session}>
      <RangeContext value={+range}>
        <div
          className={
            "app" +
            (mobile ? " expanded" : "") +
            (collapsed ? " collapsed" : "")
          }
        >
          {mobile && (
            <button
              aria-label="Close menu"
              className="backdrop"
              onClick={() => setMobile(false)}
            />
          )}
          <aside>
            <div className="brand-row">
              <Brand />
              <button
                className="icon mobile"
                aria-label="Close navigation"
                onClick={() => setMobile(false)}
              >
                <X />
              </button>
            </div>
            <nav aria-label="Main">
              {pages.map(([slug, label, Icon, , heading]) => (
                <div key={slug}>
                  {heading && <div className="group">{heading}</div>}
                  <a
                    href={"#" + slug}
                    onClick={() => setMobile(false)}
                    aria-current={slug === id ? "page" : undefined}
                    title={label}
                  >
                    <Icon size={18} />
                    <span>{label}</span>
                  </a>
                </div>
              ))}
            </nav>
            <div className="side-foot">
              {session.demo && (
                <div className="demo" title="Simulated telemetry">
                  <FlaskConical size={17} />
                  <div>
                    Demo mode<small>Simulated telemetry</small>
                  </div>
                </div>
              )}
              <div className="identity">
                <UserRound size={17} />
                <span>
                  {session.role === "admin" ? "Administrator" : "Viewer"}
                </span>
                {!session.demo && (
                  <button
                    aria-label="Sign out"
                    className="icon"
                    onClick={() => logout.mutate(undefined)}
                  >
                    <LogOut size={15} />
                  </button>
                )}
              </div>
            </div>
          </aside>
          <main className="main">
            <header>
              <button
                className="icon mobile"
                aria-label="Open navigation"
                onClick={() => setMobile(true)}
              >
                <Menu size={20} />
              </button>
              <button
                className="icon desktop"
                aria-label="Toggle sidebar"
                onClick={() => setCollapsed(!collapsed)}
              >
                <PanelLeft size={17} />
              </button>
              <h1>{title}</h1>
              <div className="tools">
                {session.demo && (
                  <span className="mini-demo">Simulated demo</span>
                )}
                <span
                  className={
                    "status " + (stream === "Connected" ? "online" : "")
                  }
                  role="status"
                >
                  <i />
                  {stream}
                </span>
                {ranged && (
                  <div className="range">
                    <Clock3 size={15} />
                    <Field
                      label="Time range"
                      options={[
                        ["300000", "Last 5 min"],
                        ["900000", "Last 15 min"],
                        ["3600000", "Last hour"],
                        ["21600000", "Last 6 hours"],
                        ["86400000", "Last 24 hours"],
                      ]}
                      value={range}
                      onChange={setRange}
                    />
                  </div>
                )}
                <button
                  aria-label="Refresh data"
                  className="icon bordered"
                  onClick={() => void client.invalidateQueries()}
                >
                  <RefreshCw className={fetching ? "rotate" : ""} size={15} />
                </button>
              </div>
            </header>
            <div className="content">
              <ErrorBox error={logout.error} />
              <Suspense fallback={<div className="skeleton" />}>
                <Page key={hash} />
              </Suspense>
            </div>
          </main>
        </div>
      </RangeContext>
    </SessionContext>
  );
}
function App() {
  const session = useSession();
  if (!session.data)
    return (
      <main className="centered">
        <Brand />
        {session.error ? (
          <ErrorBox
            error={session.error}
            retry={() => void session.refetch()}
          />
        ) : (
          <p>Connecting…</p>
        )}
      </main>
    );
  return session.data.role === "anonymous" ? (
    <Login />
  ) : (
    <Dashboard session={session.data} />
  );
}
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <App />
    </QueryClientProvider>
  </StrictMode>,
);

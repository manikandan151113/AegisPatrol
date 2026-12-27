import { useEffect, useState } from "react";
import { CaseQueue } from "./components/CaseQueue";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { UploadPanel } from "./components/UploadPanel";
import { useAsync } from "./hooks/useAsync";
import { AuditPage } from "./pages/AuditPage";
import { CasePage } from "./pages/CasePage";
import { IntelPage } from "./pages/IntelPage";
import { InvestigationPage } from "./pages/InvestigationPage";
import { MonitoringPage } from "./pages/MonitoringPage";
import { RecordsPage } from "./pages/RecordsPage";
import { SignInPage } from "./pages/SignInPage";
import { api, currentOfficer, onSignedOut, signOut } from "./services/api";

const TOOLS = ["records", "watchlists", "monitoring", "audit"] as const;
type Tool = (typeof TOOLS)[number];
const TOOL_LABELS: Record<Tool, string> = {
  records: "Records",
  watchlists: "Watchlists",
  monitoring: "Monitoring",
  audit: "Activity log",
};

type Route =
  | { view: "home" }
  | { view: "case"; id: string }
  | { view: "investigation"; id: string }
  | { view: Tool };

function parseHash(hash: string): Route {
  const [, view, id] = hash.replace(/^#/, "").split("/");
  if (view === "case" && id) return { view: "case", id: decodeURIComponent(id) };
  if (view === "investigation" && id) return { view: "investigation", id: decodeURIComponent(id) };
  const tool = TOOLS.find((t) => t === view);
  if (tool) return { view: tool };
  return { view: "home" };
}

function go(path: string) {
  window.location.hash = path;
}

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  const [queueKey, setQueueKey] = useState(0);
  const [officer, setOfficer] = useState<string | null>(currentOfficer);
  const authConfig = useAsync(() => api.authConfig(), "auth-config");
  const cases = useAsync(() => api.listCases(), `cases-${queueKey}-${officer ?? ""}`);
  const health = useAsync(() => api.health(), `health-${queueKey}`);
  const model = useAsync(() => api.llmStatus(), `llm-${queueKey}-${officer ?? ""}`);
  const refresh = () => setQueueKey((k) => k + 1);

  useEffect(() => {
    const onHash = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => onSignedOut(() => setOfficer(null)), []);

  const selectedCase = route.view === "case" ? route.id : null;

  if (authConfig.data?.auth_required && !officer) {
    return (
      <div className="shell shell-signin">
        <header className="topbar">
          <span className="brand">AegisPatrol</span>
        </header>
        <SignInPage onSignedIn={setOfficer} />
      </div>
    );
  }

  return (
    <div className="shell">
      <header className="topbar">
        <a className="brand" href="#/">
          AegisPatrol
        </a>
        <nav aria-label="Main">
          <a href="#/" aria-current={route.view === "home" || route.view === "case" ? "page" : undefined}>
            Cases
          </a>
          {TOOLS.map((t) => (
            <a key={t} href={`#/${t}`} aria-current={route.view === t ? "page" : undefined}>
              {TOOL_LABELS[t]}
            </a>
          ))}
        </nav>
        <span className={`backend ${health.error ? "is-down" : health.data ? "is-up" : ""}`} role="status">
          {health.error ? "Backend offline" : health.data ? "Backend connected" : "Connecting…"}
        </span>
        {model.data && (
          <span
            className={`backend ${model.data.available ? "is-up" : "is-off"}`}
            title={model.data.reason ?? undefined}
          >
            {model.data.available ? "Model connected" : model.data.enabled ? "Model offline" : "Model off"}
          </span>
        )}
        {officer && (
          <span className="who">
            Signed in as <strong>{officer}</strong>
            <button className="btn btn-quiet" type="button" onClick={signOut}>
              Sign out
            </button>
          </span>
        )}
      </header>

      <aside className="rail" aria-label="Case queue">
        <details className="add" open={cases.data?.length === 0}>
          <summary>Add a complaint</summary>
          <UploadPanel
            onUploaded={(id) => {
              refresh();
              go(`/case/${encodeURIComponent(id)}`);
            }}
          />
        </details>
        <h2 className="rail-title">Queue</h2>
        {cases.error && <p className="notice notice-risk">{cases.error.message}</p>}
        {cases.data && (
          <CaseQueue
            cases={cases.data}
            selectedId={selectedCase}
            onSelect={(id) => go(`/case/${encodeURIComponent(id)}`)}
          />
        )}
      </aside>

      <main className="main" id="main">
        <ErrorBoundary resetKey={window.location.hash}>
        {route.view === "home" && (
          <div className="welcome">
            <h1>Pick a case from the queue</h1>
            <p>
              Each case moves from complaint to indicators, passive website checks, risk and evidence, and ends with an
              officer's decision. Nothing is escalated without one.
            </p>
          </div>
        )}
        {route.view === "case" && (
          <CasePage
            complaintId={route.id}
            onOpenInvestigation={(id) => go(`/investigation/${encodeURIComponent(id)}`)}
            onChanged={refresh}
          />
        )}
        {route.view === "investigation" && (
          <InvestigationPage
            investigationId={route.id}
            onBack={(cid) => go(cid ? `/case/${encodeURIComponent(cid)}` : "/")}
            onChanged={refresh}
          />
        )}
        {route.view === "records" && <RecordsPage />}
        {route.view === "watchlists" && <IntelPage />}
        {route.view === "monitoring" && <MonitoringPage />}
        {route.view === "audit" && <AuditPage />}
        </ErrorBoundary>
      </main>
    </div>
  );
}

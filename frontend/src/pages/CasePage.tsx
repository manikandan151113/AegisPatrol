import { useState } from "react";
import { defang, formatTime } from "../components/format";
import { StatusChip, humanize } from "../components/StatusChip";
import { useAsync } from "../hooks/useAsync";
import { api, ApiError } from "../services/api";
import type { WorkflowResult } from "../types/api";

const WEB_TYPES = new Set(["url", "domain", "subdomain"]);

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/** Known domains this one resembles, recorded when it was extracted. */
function similarTo(metadata: Record<string, unknown>): string[] {
  const leads = Array.isArray(metadata.similarity_leads) ? metadata.similarity_leads : [];
  return leads.map((l) => String((l as { domain?: unknown }).domain ?? "")).filter(Boolean).slice(0, 3);
}

const STEP_LABELS: Record<string, string> = {
  extract: "Extract indicators",
  correlate: "Check history",
  select_targets: "Choose sites to check",
  investigate: "Check sites passively",
  classify: "Model's view",
  score: "Score risk",
  plan: "Choose next step",
  finalize: "Hand to officer",
};

const ACTION_LABELS: Record<string, string> = {
  FOLLOW_REDIRECT: "Followed the redirect to",
  RETRY_FAILED_CHECK: "Retried the check of",
  STOP: "Stopped and handed to the officer",
};

const DECIDER_LABELS: Record<string, string> = {
  local_llm: "Chosen by the local model",
  rule: "Chosen by a fixed rule",
  limit: "Limit reached",
};

export function CasePage({
  complaintId,
  onOpenInvestigation,
  onChanged,
}: {
  complaintId: string;
  onOpenInvestigation: (id: string) => void;
  onChanged: () => void;
}) {
  const { data: c, error, loading, reload } = useAsync(() => api.getCase(complaintId), complaintId);
  const [investigate, setInvestigate] = useState(true);
  const [reinvestigate, setReinvestigate] = useState(false);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<WorkflowResult | null>(null);
  const [runError, setRunError] = useState<string | null>(null);

  async function run() {
    setRunning(true);
    setRunError(null);
    setResult(null);
    try {
      const r = await api.runCase(complaintId, { run_investigations: investigate, reinvestigate });
      setResult(r);
      reload();
      onChanged();
    } catch (err) {
      setRunError(err instanceof ApiError ? err.message : "The workflow didn't run.");
    } finally {
      setRunning(false);
    }
  }

  if (loading && !c) return <p className="empty">Loading case…</p>;
  if (error) return <p className="notice notice-risk">{error.message}</p>;
  if (!c) return null;

  const checkedHosts = new Set(
    c.indicators
      .filter((i) => i.indicator_type === "url" && i.investigations.length > 0)
      .map((i) => hostOf(i.normalized_value))
      .filter((h): h is string => h !== null),
  );

  return (
    <article className="page">
      <header className="page-head">
        <div>
          <h2>{c.external_reference_id ?? "Complaint without acknowledgement number"}</h2>
          <p className="meta">
            Added {formatTime(c.ingested_at)}. Source: {humanize(c.source_type)}.
          </p>
        </div>
        <StatusChip value={c.case_status} />
      </header>

      <section aria-labelledby="narrative">
        <h3 id="narrative">What the complainant reported</h3>
        <p className="narrative">{c.incident_summary}</p>
      </section>

      <section className="run" aria-labelledby="run-title">
        <h3 id="run-title">Process this case</h3>
        <p className="hint">
          Pulls out links, UPI IDs and phone numbers, checks them against past complaints, then checks up to the
          configured number of websites passively. Private and internal addresses are always blocked.
        </p>
        <div className="run-options">
          <label className="check">
            <input type="checkbox" checked={investigate} onChange={(e) => setInvestigate(e.target.checked)} />
            Check websites (read-only, no forms submitted)
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={reinvestigate}
              disabled={!investigate}
              onChange={(e) => setReinvestigate(e.target.checked)}
            />
            Check again even if already checked
          </label>
        </div>
        <button className="btn btn-primary" onClick={run} disabled={running}>
          {running ? "Processing… this can take a minute" : "Process case"}
        </button>
        {runError && <p className="notice notice-risk">{runError}</p>}
        {result && (
          <div className="trace" role="status">
            <ol className="steps">
              {Object.keys(STEP_LABELS).map((s) => (
                <li key={s} className={result.steps.includes(s) ? "done" : "skipped"}>
                  {STEP_LABELS[s]}
                </li>
              ))}
            </ol>
            <p>
              Result: <StatusChip value={result.status} />
            </p>
            {result.agent_actions && result.agent_actions.length > 0 && (
              <div className="agent">
                <h4>Next-step decisions</h4>
                <ol>
                  {result.agent_actions.map((a, n) => (
                    <li key={n}>
                      <strong>{ACTION_LABELS[a.action]}</strong>
                      {a.target_url && (
                        <>
                          {" "}
                          <code className="url">{defang(a.target_url)}</code>
                        </>
                      )}
                      <span className="hint">
                        {DECIDER_LABELS[a.decided_by]}
                        {a.model ? ` (${a.model})` : ""}: {a.reason}
                      </span>
                    </li>
                  ))}
                </ol>
              </div>
            )}
            {result.errors.length > 0 && (
              <ul className="notes">
                {result.errors.map((e) => (
                  <li key={e}>{e}</li>
                ))}
              </ul>
            )}
            {result.investigations
              ?.filter((i) => i.error)
              .map((i) => (
                <p key={i.target_url} className="notice notice-hold">
                  <code className="url">{defang(i.target_url)}</code>: {i.error}
                </p>
              ))}
          </div>
        )}
      </section>

      <section aria-labelledby="ind-title">
        <h3 id="ind-title">Indicators found ({c.indicators.length})</h3>
        {c.indicators.length === 0 ? (
          <p className="empty">None yet. Process the case to extract them.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Type</th>
                  <th scope="col">Value</th>
                  <th scope="col">Past intelligence</th>
                  <th scope="col">Found by</th>
                  <th scope="col">Website checks</th>
                </tr>
              </thead>
              <tbody>
                {c.indicators.map((i) => (
                  <tr key={i.indicator_id}>
                    <td>{humanize(i.indicator_type)}</td>
                    <td>
                      {WEB_TYPES.has(i.indicator_type) ? (
                        <code className="url">{defang(i.normalized_value)}</code>
                      ) : (
                        <code>{i.normalized_value}</code>
                      )}
                    </td>
                    <td>
                      <StatusChip value={i.intelligence_status} />
                      {similarTo(i.metadata).map((lead) => (
                        <span key={lead} className="hint">
                          Looks like <code className="url">{defang(lead)}</code>
                        </span>
                      ))}
                    </td>
                    <td>
                      {i.extraction_source === "llm_assisted" ? "Local model" : "Rule-based parser"}
                      {i.metadata.needs_verification === true && <span className="hint">Needs checking</span>}
                    </td>
                    <td>
                      {i.investigations.length === 0 ? (
                        <span className="muted">
                          {!WEB_TYPES.has(i.indicator_type)
                            ? "Not a website"
                            : checkedHosts.has(i.normalized_value.toLowerCase())
                              ? "Covered by the link check"
                              : "Not checked"}
                        </span>
                      ) : (
                        <ul className="inv-links">
                          {i.investigations.map((inv) => (
                            <li key={inv.investigation_id}>
                              <button className="link" onClick={() => onOpenInvestigation(inv.investigation_id)}>
                                Open check from {formatTime(inv.started_at)}
                              </button>{" "}
                              <StatusChip value={inv.status} />
                            </li>
                          ))}
                        </ul>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </article>
  );
}

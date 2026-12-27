import { useState } from "react";
import { defang, formatBytes, formatTime, shortHash } from "../components/format";
import { ClassificationForm } from "../components/ClassificationForm";
import { Insights } from "../components/Insights";
import { ReviewForm } from "../components/ReviewForm";
import { ModelView } from "../components/ModelView";
import { RiskMeter } from "../components/RiskMeter";
import { Screenshot } from "../components/Screenshot";
import { StatusChip, humanize } from "../components/StatusChip";
import { useAsync } from "../hooks/useAsync";
import { api, ApiError } from "../services/api";
import type { EvidenceReport, Finding } from "../types/api";

const CATEGORY_LABELS: Record<string, string> = {
  website: "Website",
  infrastructure: "Hosting and domain",
  payment: "Payment",
};

export function InvestigationPage({
  investigationId,
  onBack,
  onChanged,
}: {
  investigationId: string;
  onBack: (complaintId: string | null) => void;
  onChanged: () => void;
}) {
  const { data: inv, error, loading, reload } = useAsync(() => api.getInvestigation(investigationId), investigationId);
  const insights = useAsync(() => api.insights(investigationId), `insights-${investigationId}`);
  const [verify, setVerify] = useState<EvidenceReport | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [shot, setShot] = useState<string | null>(null);

  async function act(name: string, fn: () => Promise<unknown>) {
    setBusy(name);
    setActionError(null);
    try {
      await fn();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : "That action failed.");
    } finally {
      setBusy(null);
    }
  }

  if (loading && !inv) return <p className="empty">Loading check…</p>;
  if (error) return <p className="notice notice-risk">{error.message}</p>;
  if (!inv) return null;

  const latest = inv.risk_assessments[0] ?? null;
  const rules = latest ? [...latest.website_risk.contributing_rules, ...latest.payment_risk.contributing_rules] : [];
  const raised = rules.filter((r) => r.status === "PRESENT");
  const cleared = rules.filter((r) => r.status === "ABSENT");
  const byCategory = groupFindings(inv.findings);
  const verifyById = new Map(verify?.reports.map((r) => [r.evidence_id, r]) ?? []);
  const excludedCodes = new Set(latest?.excluded_findings.map((e) => e.criterion_code) ?? []);

  return (
    <article className="page">
      <button className="link back" onClick={() => onBack(inv.complaint_id)}>
        Back to case
      </button>
      <header className="page-head">
        <div>
          <h2>Website check</h2>
          <p className="meta">
            <code className="url" title="Defanged so it can't be opened by accident">
              {defang(inv.target_url)}
            </code>
          </p>
          <p className="meta">
            Started {formatTime(inv.started_at)}. Finished {formatTime(inv.completed_at)}.
          </p>
        </div>
        <StatusChip value={inv.status} />
      </header>
      {inv.failure_reason && <p className="notice notice-hold">{inv.failure_reason}</p>}
      {inv.status === "PARTIAL" && (
        <p className="notice notice-hold">
          Only part of the site could be collected. Anything missing is marked not assessable, never as safe.
        </p>
      )}

      <section aria-labelledby="risk-title">
        <div className="section-head">
          <h3 id="risk-title">Risk</h3>
          {inv.scorable && (
            <button
              className="btn"
              disabled={busy !== null}
              onClick={() => act("score", async () => { await api.scoreInvestigation(inv.investigation_id); reload(); insights.reload(); onChanged(); })}
            >
              {busy === "score" ? "Scoring…" : latest ? "Score again" : "Score risk"}
            </button>
          )}
        </div>
        {latest ? (
          <>
            {latest.page_access && !latest.page_access.readable && (
              <p className="notice notice-hold">
                The page couldn't be read ({humanize(latest.page_access.state ?? "UNAVAILABLE").toLowerCase()}
                {latest.page_access.http_status ? `, HTTP ${latest.page_access.http_status}` : ""}). This doesn't mean the
                site is safe: scam pages are often taken down quickly.
              </p>
            )}
            {latest.overall && (
              <p className="overall">
                <strong>Overall risk</strong>
                <StatusChip value={latest.overall.risk_level} />
                <span>
                  {latest.overall.score_percentage == null ? "No score" : `${latest.overall.score_percentage}% weighted score`}
                </span>
                <span>
                  {latest.overall.red_flag_count} red flags in {latest.overall.applicable_criteria_count} criteria checked
                  {latest.overall.red_flag_percentage != null && ` (${latest.overall.red_flag_percentage}%)`}
                </span>
              </p>
            )}
            <div className="meters">
              <RiskMeter label="Website risk" risk={latest.website_risk} />
              <RiskMeter label="Payment risk" risk={latest.payment_risk} />
            </div>
            <p className="hint">
              {latest.configuration_status === "PROVISIONAL" && (
                <strong>Provisional scores: these rules are not officially approved. </strong>
              )}
              Scored {formatTime(latest.assessed_at)} with {latest.scoring_version}.
              {[latest.website_risk.risk_band, latest.payment_risk.risk_band].includes("UNCONFIGURED") &&
                " Where rules aren't approved yet, no percentage is shown."}
            </p>
            {raised.length > 0 && (
              <>
                <h4>Red flags</h4>
                <ul className="notes">
                  {raised.map((r) => (
                    <li key={r.criterion_code}>
                      <strong>{r.title}</strong>: {r.reason}
                    </li>
                  ))}
                </ul>
              </>
            )}
            {cleared.length > 0 && (
              <details className="excluded">
                <summary>{cleared.length} criteria checked and not found</summary>
                <ul>
                  {cleared.map((r) => (
                    <li key={r.criterion_code}>{r.title}</li>
                  ))}
                </ul>
              </details>
            )}
            <ModelView view={latest.model_classification} />
            {latest.excluded_findings.length > 0 && (
              <details className="excluded">
                <summary>{latest.excluded_findings.length} observations not used in the score</summary>
                <p className="hint">
                  These are recorded facts about the site, not approved fraud criteria, so they don't change the score.
                </p>
                <ul>
                  {latest.excluded_findings.map((e) => (
                    <li key={`${e.category}-${e.criterion_code}`}>
                      <code>{e.criterion_code}</code> <StatusChip value={e.status} observational />
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </>
        ) : (
          <p className="empty">
            {inv.scorable ? "Not scored yet." : `A ${humanize(inv.status).toLowerCase()} check can't be scored.`}
          </p>
        )}
      </section>

      {insights.data && <Insights data={insights.data} investigationId={inv.investigation_id} onChanged={insights.reload} />}
      {insights.error && <p className="notice notice-hold">Payment and hosting details couldn't be loaded: {insights.error.message}</p>}

      <section aria-labelledby="findings-title">
        <h3 id="findings-title">What the check found</h3>
        {inv.findings.length === 0 && <p className="empty">No findings were recorded.</p>}
        {latest && latest.excluded_findings.length > 0 && (
          <p className="hint">
            Grey “Observed” items are facts recorded about the site. Only approved fraud criteria change the risk score.
          </p>
        )}
        {Object.entries(byCategory).map(([cat, items]) => {
          const { shown, collapsed } = collapseUnconfigured(items);
          return (
            <div key={cat} className="finding-group">
              <h4>{CATEGORY_LABELS[cat] ?? humanize(cat)}</h4>
              <ul className="findings">
                {shown.map((f) => (
                  <li key={f.finding_id}>
                    <StatusChip value={f.status} observational={excludedCodes.has(f.criterion_code)} />
                    <span className="finding-title">{f.title}</span>
                    {f.not_assessable_reason && <span className="muted">{humanize(f.not_assessable_reason)}</span>}
                  </li>
                ))}
                {collapsed && !latest?.overall && (
                  <li>
                    <StatusChip value="NOT_ASSESSABLE" />
                    <span className="finding-title">
                      {collapsed.count} payment red-flag checks are waiting for the official criteria
                    </span>
                    <span className="muted">{collapsed.reason}</span>
                  </li>
                )}
              </ul>
            </div>
          );
        })}
      </section>

      <section aria-labelledby="evidence-title">
        <div className="section-head">
          <h3 id="evidence-title">Evidence ({inv.evidence.length})</h3>
          {inv.evidence.length > 0 && (
            <button
              className="btn"
              disabled={busy !== null}
              onClick={() => act("verify", async () => setVerify(await api.verifyEvidence(inv.investigation_id)))}
            >
              {busy === "verify" ? "Checking…" : "Check file hashes"}
            </button>
          )}
        </div>
        {verify && (
          <p className={`notice ${verify.overall_status === "VERIFIED" ? "notice-ok" : "notice-risk"}`} role="status">
            {verify.overall_status === "VERIFIED"
              ? `All ${verify.counts.VERIFIED} files match the hashes recorded when they were collected.`
              : `Hash check result: ${humanize(verify.overall_status)}. ${verify.counts.CORRUPTED ?? 0} changed, ${verify.counts.UNVERIFIED ?? 0} unreadable.`}
          </p>
        )}
        {inv.evidence.length === 0 ? (
          <p className="empty">No evidence was collected.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Artifact</th>
                  <th scope="col">SHA-256</th>
                  <th scope="col">Size</th>
                  <th scope="col">Integrity</th>
                  <th scope="col">
                    <span className="sr-only">View</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {inv.evidence.map((e) => {
                  const live = verifyById.get(e.evidence_id);
                  return (
                    <tr key={e.evidence_id}>
                      <td>{humanize(e.artifact_type)}</td>
                      <td>
                        <code title={e.sha256_hash}>{shortHash(e.sha256_hash)}</code>
                      </td>
                      <td>{formatBytes(e.byte_size)}</td>
                      <td>
                        <StatusChip value={live?.status ?? e.verification_status} />
                      </td>
                      <td>
                        {e.artifact_type === "screenshot" && (
                          <button className="link" onClick={() => setShot(shot === e.evidence_id ? null : e.evidence_id)}>
                            {shot === e.evidence_id ? "Hide" : "View"}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {shot && (
          <figure className="shot">
            <Screenshot evidenceId={shot} />
            <figcaption className="hint">Shown only after its hash was re-checked on the server.</figcaption>
          </figure>
        )}
      </section>

      {actionError && <p className="notice notice-risk">{actionError}</p>}

      {insights.data && inv.scorable && (
        <ClassificationForm
          key={latest?.risk_assessment_id ?? "unscored"}
          investigationId={inv.investigation_id}
          insights={insights.data}
          assessment={latest}
          evidence={inv.evidence}
          onSaved={() => {
            insights.reload();
            onChanged();
          }}
        />
      )}

      <section aria-labelledby="decisions-title">
        <h3 id="decisions-title">Officer decisions ({inv.reviews.length})</h3>
        {inv.reviews.length > 0 && (
          <ol className="reviews">
            {inv.reviews.map((r) => (
              <li key={r.review_id}>
                <div className="review-head">
                  <StatusChip value={r.decision} />
                  {r.approved_official_action && <span className="chip chip-risk">Official action approved</span>}
                  <span className="muted">
                    {r.reviewer_id}, {formatTime(r.reviewed_at)}
                  </span>
                </div>
                <p>{r.rationale}</p>
              </li>
            ))}
          </ol>
        )}
        {latest ? (
          <ReviewForm
            investigationId={inv.investigation_id}
            assessment={latest}
            onSubmitted={() => {
              reload();
              onChanged();
            }}
          />
        ) : (
          <p className="empty">Score this check before recording a decision.</p>
        )}
      </section>
    </article>
  );
}

/** Fold the unconfigured PAYMENT_SLOT_xx placeholders into one line; they all say the same thing. */
function collapseUnconfigured(items: Finding[]): { shown: Finding[]; collapsed: { count: number; reason: string } | null } {
  const slots = items.filter((f) => /^PAYMENT_SLOT_\d+$/.test(f.criterion_code) && f.status === "NOT_ASSESSABLE");
  if (slots.length < 2) return { shown: items, collapsed: null };
  const reasons = new Set(slots.map((s) => s.not_assessable_reason ?? ""));
  if (reasons.size !== 1) return { shown: items, collapsed: null };
  return {
    shown: items.filter((f) => !slots.includes(f)),
    collapsed: { count: slots.length, reason: humanize([...reasons][0] || "Not configured") },
  };
}

function groupFindings(findings: Finding[]): Record<string, Finding[]> {
  const out: Record<string, Finding[]> = {};
  for (const f of findings) (out[f.category] ??= []).push(f);
  return out;
}

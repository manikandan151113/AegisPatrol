import { useState } from "react";
import { api } from "../services/api";
import type { ClassificationAction, EvidenceItem, Insights, RiskAssessment } from "../types/api";
import { formatTime } from "./format";
import { OfficerField, errorText } from "./OfficerField";
import { readOfficer, rememberOfficer } from "./officer";
import { humanize } from "./StatusChip";

const ACTIONS: { value: ClassificationAction; label: string }[] = [
  { value: "ACCEPT", label: "Accept the AI suggestion" },
  { value: "MODIFY", label: "Choose another type" },
  { value: "REJECT", label: "Reject the AI suggestion" },
  { value: "FURTHER_EXAMINATION", label: "Needs further examination" },
  { value: "BENIGN", label: "Benign or false positive" },
];

/** The officer's verdict on the website type and on each red flag. */
export function ClassificationForm({
  investigationId,
  insights,
  assessment,
  evidence,
  onSaved,
}: {
  investigationId: string;
  insights: Insights;
  assessment: RiskAssessment | null;
  evidence: EvidenceItem[];
  onSaved: () => void;
}) {
  const suggested = insights.ai_category;
  const [officer, setOfficer] = useState(readOfficer);
  const [action, setAction] = useState<ClassificationAction>(suggested ? "ACCEPT" : "MODIFY");
  const [category, setCategory] = useState("");
  const [remarks, setRemarks] = useState("");
  const [verdicts, setVerdicts] = useState<Record<string, string>>({});
  const [cited, setCited] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const latest = insights.classifications[0];
  const flags = assessment
    ? [...assessment.website_risk.contributing_rules, ...assessment.payment_risk.contributing_rules].filter((r) => r.status === "PRESENT")
    : [];

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      rememberOfficer(officer);
      await api.classify(investigationId, {
        officer_id: officer.trim(),
        action,
        category: action === "MODIFY" ? category : null,
        remarks: remarks.trim(),
        evidence_ids: cited,
        flag_verdicts: Object.fromEntries(Object.entries(verdicts).filter(([, v]) => v)),
      });
      setRemarks("");
      onSaved();
    } catch (err) {
      setError(errorText(err, "The classification wasn't saved."));
    } finally {
      setBusy(false);
    }
  }

  async function notice(format: "docx" | "pdf") {
    setError(null);
    try {
      await api.download(`/orchestration/investigations/${encodeURIComponent(investigationId)}/notice?format=${format}`);
    } catch (err) {
      setError(errorText(err, "The notice wasn't created."));
    }
  }

  return (
    <section aria-labelledby="class-title">
      <h3 id="class-title">Website type</h3>
      <p>
        AI suggestion: <strong>{suggested ? insights.categories[suggested] : "None"}</strong>. Officer check:{" "}
        <strong>{insights.verification}</strong>
        {latest?.final_category && ` as ${insights.categories[latest.final_category] ?? humanize(latest.final_category)}`}.
      </p>
      {latest && (
        <p className="hint">
          {humanize(latest.action)} by {latest.reviewer_id}, {formatTime(latest.reviewed_at)}: {latest.remarks}
        </p>
      )}
      {insights.verification === "Confirmed" && latest?.final_category !== "BENIGN" && (
        <div className="row">
          <button type="button" className="btn" onClick={() => notice("docx")}>
            Draft notice (Word)
          </button>
          <button type="button" className="btn" onClick={() => notice("pdf")}>
            Draft notice (PDF)
          </button>
          <span className="hint">A draft under section 79(3)(b). An authorised officer must complete and issue it.</span>
        </div>
      )}
      <form className="review" onSubmit={submit} aria-label="Classify this website">
        <OfficerField value={officer} onChange={setOfficer} />
        <label>
          Your verdict
          <select value={action} onChange={(e) => setAction(e.target.value as ClassificationAction)}>
            {ACTIONS.filter((a) => suggested || (a.value !== "ACCEPT" && a.value !== "REJECT")).map((a) => (
              <option key={a.value} value={a.value}>
                {a.label}
              </option>
            ))}
          </select>
        </label>
        {action === "MODIFY" && (
          <label>
            Website type
            <select value={category} onChange={(e) => setCategory(e.target.value)} required>
              <option value="">Choose a type</option>
              {Object.entries(insights.categories).map(([code, label]) => (
                <option key={code} value={code}>
                  {label}
                </option>
              ))}
            </select>
          </label>
        )}
        {flags.length > 0 && (
          <fieldset className="decisions">
            <legend>Red flags (only confirmed ones go into a notice)</legend>
            {flags.map((f) => (
              <label key={f.criterion_code} className="flag-verdict">
                <span>{f.title}</span>
                <select
                  value={verdicts[f.criterion_code] ?? ""}
                  onChange={(e) => setVerdicts({ ...verdicts, [f.criterion_code]: e.target.value })}
                >
                  <option value="">Not checked</option>
                  <option value="CONFIRMED">Confirmed</option>
                  <option value="REJECTED">Rejected</option>
                </select>
              </label>
            ))}
          </fieldset>
        )}
        {evidence.length > 0 && (
          <fieldset className="decisions">
            <legend>Supporting evidence</legend>
            {evidence.map((ev) => (
              <label key={ev.evidence_id} className="check">
                <input
                  type="checkbox"
                  checked={cited.includes(ev.evidence_id)}
                  onChange={(e) =>
                    setCited(e.target.checked ? [...cited, ev.evidence_id] : cited.filter((id) => id !== ev.evidence_id))
                  }
                />
                {humanize(ev.artifact_type)}
              </label>
            ))}
          </fieldset>
        )}
        <label>
          Remarks
          <textarea value={remarks} onChange={(e) => setRemarks(e.target.value)} rows={2} maxLength={4000} required />
        </label>
        {error && (
          <p className="notice notice-risk" role="alert">
            {error}
          </p>
        )}
        <button className="btn btn-primary" type="submit" disabled={busy || !officer.trim() || !remarks.trim()}>
          {busy ? "Saving…" : "Save website type"}
        </button>
      </form>
    </section>
  );
}

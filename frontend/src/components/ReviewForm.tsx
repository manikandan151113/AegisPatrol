import { useEffect, useState } from "react";
import { api, ApiError, currentOfficer } from "../services/api";
import type { Decision, RiskAssessment } from "../types/api";

const DECISIONS: { value: Decision; label: string; help: string }[] = [
  { value: "REQUEST_MORE_EVIDENCE", label: "Request more evidence", help: "Keep the case open and ask for more information." },
  { value: "HOLD", label: "Put on hold", help: "Pause the case without a decision." },
  { value: "DISMISS", label: "Dismiss", help: "No further action on this target." },
  { value: "APPROVE_ESCALATION", label: "Approve escalation", help: "Escalate this case. Official action needs the box below." },
];

const OFFICER_KEY = "aegispatrol.officerId";

function readOfficer(): string {
  try {
    return localStorage.getItem(OFFICER_KEY) ?? "";
  } catch {
    return "";
  }
}

export function ReviewForm({
  investigationId,
  assessment,
  onSubmitted,
}: {
  investigationId: string;
  assessment: RiskAssessment;
  onSubmitted: () => void;
}) {
  const signedIn = currentOfficer();
  const [officer, setOfficer] = useState(() => signedIn ?? readOfficer());
  const [decision, setDecision] = useState<Decision>("REQUEST_MORE_EVIDENCE");
  const [rationale, setRationale] = useState("");
  const [official, setOfficial] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (decision !== "APPROVE_ESCALATION") setOfficial(false);
  }, [decision]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      try {
        if (!signedIn) localStorage.setItem(OFFICER_KEY, officer.trim());
      } catch {
        /* storage unavailable: officer ID is just not remembered */
      }
      await api.submitReview({
        investigation_id: investigationId,
        risk_assessment_id: assessment.risk_assessment_id,
        reviewer_id: officer.trim(),
        decision,
        rationale: rationale.trim(),
        approved_official_action: official,
      });
      setRationale("");
      setOfficial(false);
      onSubmitted();
    } catch (err) {
      if (err instanceof ApiError) {
        const detail = err.details.map((d) => d.reason).join(" ");
        setError(detail ? `${err.message} ${detail}` : err.message);
      } else setError("The review wasn't saved.");
    } finally {
      setBusy(false);
    }
  }

  const ready = officer.trim() && rationale.trim() && !busy;

  return (
    <form className="review" onSubmit={submit} aria-labelledby="review-title">
      <h3 id="review-title">Record your decision</h3>
      <p className="hint">
        Nothing happens to the target until an officer records a decision here. Decisions are permanent and logged.
      </p>
      <label>
        Officer ID
        <input
          value={officer}
          onChange={(e) => setOfficer(e.target.value)}
          readOnly={signedIn !== null}
          aria-describedby={signedIn ? "officer-locked" : undefined}
          maxLength={128}
          pattern="[A-Za-z0-9._@\-]+"
          title="Letters, digits and . _ @ - only"
          autoComplete="username"
          required
        />
      </label>
      {signedIn && (
        <span className="hint" id="officer-locked">
          Recorded under your signed-in ID.
        </span>
      )}
      <fieldset className="decisions">
        <legend>Decision</legend>
        {DECISIONS.map((d) => (
          <label key={d.value} className="decision">
            <input
              type="radio"
              name="decision"
              value={d.value}
              checked={decision === d.value}
              onChange={() => setDecision(d.value)}
            />
            <span>
              <strong>{d.label}</strong>
              <span className="hint">{d.help}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <label>
        Reason for this decision
        <textarea
          value={rationale}
          onChange={(e) => setRationale(e.target.value)}
          rows={3}
          maxLength={4000}
          required
          placeholder="Which evidence supports it?"
        />
      </label>
      <label className={`official ${decision === "APPROVE_ESCALATION" ? "" : "is-disabled"}`}>
        <input
          type="checkbox"
          checked={official}
          disabled={decision !== "APPROVE_ESCALATION"}
          onChange={(e) => setOfficial(e.target.checked)}
        />
        <span>
          Approve official action
          <span className="hint">
            Only with escalation. Every evidence file is re-checked against its recorded hash first.
          </span>
        </span>
      </label>
      {error && (
        <p className="notice notice-risk" role="alert">
          {error}
        </p>
      )}
      <button className={`btn ${official ? "btn-danger" : "btn-primary"}`} type="submit" disabled={!ready}>
        {busy ? "Saving…" : official ? "Approve official action" : "Save decision"}
      </button>
    </form>
  );
}

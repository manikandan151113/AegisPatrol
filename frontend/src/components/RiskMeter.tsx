import type { CategoryRisk } from "../types/api";
import { StatusChip } from "./StatusChip";

/**
 * Coverage-aware risk meter.
 *
 * The track is drawn only as wide as the share of criteria that were actually assessed;
 * the rest is hatched as "not checked". A high score over 10% coverage therefore looks
 * thin, and nothing unchecked is ever shown as safe.
 */
export function RiskMeter({ label, risk }: { label: string; risk: CategoryRisk }) {
  const coverage = clamp(risk.coverage_percentage);
  const score = risk.score_percentage == null ? null : clamp(risk.score_percentage);
  const filled = score == null ? 0 : (coverage * score) / 100;

  return (
    <figure className="meter">
      <figcaption className="meter-head">
        <span className="meter-label">{label}</span>
        <StatusChip value={risk.risk_band} />
      </figcaption>
      <div
        className="meter-track"
        role="img"
        aria-label={`${label}: ${score == null ? "no score" : `${score}% risk`} over ${coverage}% of criteria checked`}
      >
        <div className="meter-assessed" style={{ width: `${coverage}%` }} />
        <div className="meter-fill" style={{ width: `${filled}%` }} />
      </div>
      <dl className="meter-stats">
        <div>
          <dt>Risk score</dt>
          <dd>{score == null ? "None" : `${score}%`}</dd>
        </div>
        <div>
          <dt>Criteria checked</dt>
          <dd>
            {risk.assessable_criteria_count} of {risk.total_criteria_count} ({coverage}%)
          </dd>
        </div>
        <div>
          <dt>Model confidence</dt>
          <dd>{risk.model_confidence == null ? "Not used" : risk.model_confidence.toFixed(2)}</dd>
        </div>
      </dl>
    </figure>
  );
}

function clamp(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n * 10) / 10));
}

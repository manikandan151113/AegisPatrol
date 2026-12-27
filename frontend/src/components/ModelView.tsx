import type { ModelClassification } from "../types/api";

const WEBSITE_TYPES: Record<string, string> = {
  PAYMENT_PAGE: "Payment page",
  LOGIN_OR_KYC_FORM: "Login or KYC form",
  ONLINE_SHOP: "Online shop",
  INVESTMENT_OR_TRADING_PLATFORM: "Investment or trading platform",
  LOAN_APP_OR_LENDING: "Loan app or lending",
  JOB_OR_TASK_PORTAL: "Job or task portal",
  BETTING_OR_GAMING: "Betting or gaming",
  INFORMATION_PAGE: "Information page",
  PARKED_OR_EMPTY: "Parked or empty",
  BLOCKED_OR_CAPTCHA: "Blocked or CAPTCHA",
  OTHER: "Other",
};

const FRAUD_TYPES: Record<string, string> = {
  BANK_KYC_IMPERSONATION: "Bank or KYC impersonation",
  GOVERNMENT_IMPERSONATION: "Government impersonation",
  INVESTMENT_FRAUD: "Investment fraud",
  LOAN_APP_FRAUD: "Loan app fraud",
  JOB_OR_TASK_FRAUD: "Job or task fraud",
  FAKE_ONLINE_SHOP: "Fake online shop",
  LOTTERY_OR_PRIZE: "Lottery or prize",
  FAKE_CUSTOMER_SUPPORT: "Fake customer support",
  CRYPTO_FRAUD: "Crypto fraud",
  ILLEGAL_BETTING: "Illegal betting",
  GENERIC_PHISHING: "Phishing",
  NO_FRAUD_INDICATED: "No fraud indicated",
  UNCLEAR: "Unclear",
};

/** The local model's advisory view. Kept visibly apart from the risk score. */
export function ModelView({ view }: { view: ModelClassification | null | undefined }) {
  if (!view) return null;
  return (
    <section className="model-view" aria-labelledby="model-view-title">
      <h3 id="model-view-title">Model's view</h3>
      {view.status === "OK" ? (
        <>
          <p className="model-view-call">
            <strong>{FRAUD_TYPES[view.fraud_type ?? ""] ?? view.fraud_type}</strong>
            <span> · {WEBSITE_TYPES[view.website_type ?? ""] ?? view.website_type}</span>
            <span className="chip chip-info">{Math.round((view.confidence ?? 0) * 100)}% confidence</span>
          </p>
          {view.complaint_fraud_type && (
            <p className="hint">
              Complaint alleges: {FRAUD_TYPES[view.complaint_fraud_type] ?? view.complaint_fraud_type}. The line above is
              what the captured page supports.
            </p>
          )}
          {view.reasons && view.reasons.length > 0 && (
            <ul className="notes">
              {view.reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          )}
          <p className="hint">
            A suggestion from the local model{view.model ? ` (${view.model})` : ""}. It isn't part of the risk score;
            accept, change or reject it in your decision.
          </p>
        </>
      ) : (
        <p className="hint">No suggestion for this check. {view.reason}</p>
      )}
    </section>
  );
}

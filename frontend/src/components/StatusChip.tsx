type Tone = "ok" | "risk" | "hold" | "info" | "muted";

const TONES: Record<string, Tone> = {
  VERIFIED: "ok",
  COMPLETED: "ok",
  ABSENT: "ok",
  LOW: "ok",
  DISMISS: "muted",
  PRESENT: "risk",
  CORRUPTED: "risk",
  BLOCKED: "risk",
  FAILED: "risk",
  HIGH: "risk",
  CRITICAL: "risk",
  APPROVE_ESCALATION: "risk",
  MEDIUM: "hold",
  PARTIAL: "hold",
  HOLD: "hold",
  REQUEST_MORE_EVIDENCE: "hold",
  AWAITING_OFFICER_REVIEW: "hold",
  NOT_ASSESSABLE: "muted",
  INSUFFICIENT_DATA: "muted",
  UNCONFIGURED: "muted",
  UNVERIFIED: "muted",
  NOT_AVAILABLE: "muted",
  UNKNOWN_NEW: "muted",
  WHITELISTED: "ok",
  BLACKLISTED: "risk",
  PREVIOUSLY_ACTIONED: "risk",
  PREVIOUSLY_REPORTED: "hold",
  UNDER_MONITORING: "hold",
  CONFIRMED_BLACKLISTED: "risk",
  SUSPECTED: "hold",
  REPORTED: "hold",
  NOT_FOUND: "muted",
  UNKNOWN: "muted",
};

const LABELS: Record<string, string> = {
  AWAITING_OFFICER_REVIEW: "Awaiting review",
  INVESTIGATED_NOT_SCORED: "Investigated, not scored",
  INSUFFICIENT_DATA: "Not enough data",
  UNCONFIGURED: "Rules not approved yet",
  NOT_ASSESSABLE: "Not assessable",
  APPROVE_ESCALATION: "Escalation approved",
  REQUEST_MORE_EVIDENCE: "More evidence requested",
  DISMISS: "Dismissed",
  HOLD: "On hold",
  NEW: "New",
  UNKNOWN_NEW: "New",
  WHITELISTED: "Whitelisted or benign",
  CONFIRMED_BLACKLISTED: "Blacklisted",
  NOT_FOUND: "Not in any list",
  UNKNOWN: "Unknown",
  UPI_ID: "UPI ID",
  upi_id: "UPI ID",
  ifsc: "IFSC code",
  EXTRACTED: "Indicators extracted",
};

const ACRONYMS = new Set(["html", "tls", "dns", "upi", "json", "http", "rdap", "url", "ip", "sha256", "ocr", "qr", "kyc", "ssrf"]);

export function humanize(value: string): string {
  if (LABELS[value]) return LABELS[value];
  const s = value
    .replace(/_/g, " ")
    .toLowerCase()
    .split(" ")
    .map((w) => (ACRONYMS.has(w) ? w.toUpperCase() : w))
    .join(" ");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** `observational` findings are recorded facts, not risk signals, so they never use risk colours. */
export function StatusChip({ value, observational = false }: { value: string; observational?: boolean }) {
  if (observational && (value === "PRESENT" || value === "ABSENT")) {
    return <span className="chip chip-info">{value === "PRESENT" ? "Observed" : "Not observed"}</span>;
  }
  const tone = TONES[value] ?? "info";
  return <span className={`chip chip-${tone}`}>{humanize(value)}</span>;
}

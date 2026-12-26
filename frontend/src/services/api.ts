import type {
  ApiErrorBody,
  AuditEntry,
  CaseDetail,
  CaseSummary,
  Decision,
  EvidenceReport,
  InvestigationDetail,
  RiskAssessment,
  Review,
  UploadResult,
  WorkflowResult,
} from "../types/api";

// Same-origin by default: the Vite dev server proxies /api to the local backend.
const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") ?? "/api/v1";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details: { field: string; reason: string }[] = [],
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { ...init, credentials: "omit", referrerPolicy: "no-referrer" });
  } catch {
    throw new ApiError(0, "BACKEND_UNREACHABLE", "Can't reach the AegisPatrol backend on 127.0.0.1:8000. Start it, then try again.");
  }
  const text = await res.text();
  const body = text ? safeJson(text) : null;
  if (!res.ok) {
    const err = (body as ApiErrorBody | null)?.error;
    throw new ApiError(res.status, err?.code ?? "HTTP_ERROR", err?.message ?? `Request failed (${res.status}).`, err?.details ?? []);
  }
  return body as T;
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export const api = {
  health: () => request<{ status: string }>("/health"),
  listCases: () => request<CaseSummary[]>("/orchestration/cases"),
  getCase: (id: string) => request<CaseDetail>(`/orchestration/cases/${encodeURIComponent(id)}`),
  runCase: (id: string, opts: { run_investigations: boolean; reinvestigate: boolean }) =>
    request<WorkflowResult>(`/orchestration/cases/${encodeURIComponent(id)}/run`, json(opts)),
  uploadText: (summary: string, reference: string) => {
    const form = new FormData();
    form.set("incident_summary", summary);
    if (reference.trim()) form.set("external_reference_id", reference.trim());
    return request<UploadResult>("/complaints/upload", { method: "POST", body: form });
  },
  uploadFile: (file: File) => {
    const form = new FormData();
    form.set("file", file);
    return request<UploadResult>("/complaints/upload", { method: "POST", body: form });
  },
  getInvestigation: (id: string) =>
    request<InvestigationDetail>(`/orchestration/investigations/${encodeURIComponent(id)}`),
  scoreInvestigation: (id: string) =>
    request<RiskAssessment>(`/orchestration/investigations/${encodeURIComponent(id)}/score`, json({})),
  verifyEvidence: (id: string) =>
    request<EvidenceReport>(`/orchestration/investigations/${encodeURIComponent(id)}/verify-evidence`, json({})),
  screenshotUrl: (evidenceId: string) => `${BASE}/orchestration/evidence/${encodeURIComponent(evidenceId)}/screenshot`,
  submitReview: (body: {
    investigation_id: string;
    risk_assessment_id: string;
    reviewer_id: string;
    decision: Decision;
    rationale: string;
    approved_official_action: boolean;
  }) => request<Review>("/reviews", json(body)),
  audit: (entityId?: string) =>
    request<AuditEntry[]>(`/orchestration/audit${entityId ? `?entity_id=${encodeURIComponent(entityId)}` : ""}`),
};

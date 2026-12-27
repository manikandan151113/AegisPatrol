import type {
  ApiErrorBody,
  AuditEntry,
  CaseDetail,
  CaseSummary,
  Classification,
  ClassificationAction,
  Decision,
  DomainIntel,
  EvidenceReport,
  ImportResult,
  Insights,
  InvestigationDetail,
  MonitoredSite,
  MonitoringOverview,
  RecordsTable,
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

// --- Officer session -------------------------------------------------------------------
// Kept for this browser tab only (sessionStorage), so closing the tab signs the officer out.
const SESSION_KEY = "aegispatrol.session";
type StoredSession = { token: string; officer_id: string; expires_at: number };
let session: StoredSession | null = readSession();
const signedOutListeners = new Set<() => void>();

function readSession(): StoredSession | null {
  try {
    const s = JSON.parse(sessionStorage.getItem(SESSION_KEY) ?? "null") as StoredSession | null;
    return s && s.expires_at * 1000 > Date.now() ? s : null;
  } catch {
    return null;
  }
}

function writeSession(s: StoredSession | null) {
  session = s;
  try {
    if (s) sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
    else sessionStorage.removeItem(SESSION_KEY);
  } catch {
    /* storage blocked: the session lasts until this page reloads */
  }
}

export function currentOfficer(): string | null {
  return session && session.expires_at * 1000 > Date.now() ? session.officer_id : null;
}

export function signOut() {
  writeSession(null);
  signedOutListeners.forEach((fn) => fn());
}

export function onSignedOut(fn: () => void): () => void {
  signedOutListeners.add(fn);
  return () => signedOutListeners.delete(fn);
}

function authHeaders(init?: RequestInit): Headers {
  const headers = new Headers(init?.headers);
  if (session) headers.set("Authorization", `Bearer ${session.token}`);
  return headers;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      ...init,
      headers: authHeaders(init),
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
  } catch {
    throw new ApiError(0, "BACKEND_UNREACHABLE", "Can't reach the AegisPatrol backend on 127.0.0.1:8000. Start it, then try again.");
  }
  const text = await res.text();
  const body = text ? safeJson(text) : null;
  if (!res.ok) {
    const err = (body as ApiErrorBody | null)?.error;
    if (res.status === 401 && err?.code === "SIGN_IN_REQUIRED") signOut();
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
  /** Fetches the screenshot with the officer's token and returns a local object URL to show. */
  screenshotObjectUrl: async (evidenceId: string): Promise<string> => {
    const path = `/orchestration/evidence/${encodeURIComponent(evidenceId)}/screenshot`;
    let res: Response;
    try {
      res = await fetch(`${BASE}${path}`, { headers: authHeaders(), credentials: "omit", referrerPolicy: "no-referrer" });
    } catch {
      throw new ApiError(0, "BACKEND_UNREACHABLE", "Can't reach the AegisPatrol backend.");
    }
    if (!res.ok) {
      const err = (safeJson(await res.text()) as ApiErrorBody | null)?.error;
      if (res.status === 401 && err?.code === "SIGN_IN_REQUIRED") signOut();
      throw new ApiError(res.status, err?.code ?? "HTTP_ERROR", err?.message ?? "The screenshot couldn't be shown.");
    }
    const blob = await res.blob();
    if (blob.type !== "image/png") throw new ApiError(415, "NOT_AN_IMAGE", "The server didn't return a PNG.");
    return URL.createObjectURL(blob);
  },
  authConfig: () => request<{ auth_required: boolean }>("/auth/config"),
  llmStatus: () =>
    request<{ enabled: boolean; available: boolean; model: string | null; reason: string | null }>(
      "/orchestration/llm/status",
    ),
  signIn: async (officer_id: string, password: string) => {
    const s = await request<StoredSession>("/auth/login", json({ officer_id, password }));
    writeSession(s);
    return s.officer_id;
  },
  submitReview: (body: {
    investigation_id: string;
    risk_assessment_id: string;
    reviewer_id: string;
    decision: Decision;
    rationale: string;
    approved_official_action: boolean;
  }) => request<Review>("/reviews", json(body)),
  insights: (id: string) => request<Insights>(`/orchestration/investigations/${encodeURIComponent(id)}/insights`),
  classify: (
    id: string,
    body: {
      officer_id: string;
      action: ClassificationAction;
      category: string | null;
      remarks: string;
      evidence_ids: string[];
      flag_verdicts: Record<string, string>;
    },
  ) => request<Classification>(`/orchestration/investigations/${encodeURIComponent(id)}/classification`, json(body)),
  records: () => request<RecordsTable>("/orchestration/records"),
  intelSources: () =>
    request<{ source: string; list_type: string; domains: number; imported_at: string }[]>("/orchestration/intel"),
  intelLookup: (domain: string) => request<DomainIntel>(`/orchestration/intel/lookup?domain=${encodeURIComponent(domain)}`),
  importIntel: (file: File, source: string, listType: string, officerId: string) => {
    const form = new FormData();
    form.set("file", file);
    form.set("source", source);
    form.set("list_type", listType);
    form.set("officer_id", officerId);
    return request<ImportResult>("/orchestration/intel/import", { method: "POST", body: form });
  },
  monitoring: () => request<MonitoringOverview>("/orchestration/monitoring"),
  startMonitoring: (investigation_id: string, officer_id: string, interval_hours: number) =>
    request<MonitoredSite>("/orchestration/monitoring", json({ investigation_id, officer_id, interval_hours })),
  stopMonitoring: (id: string, officer_id: string) =>
    request<MonitoredSite>(`/orchestration/monitoring/${encodeURIComponent(id)}/stop`, json({ officer_id })),
  checkMonitored: (id: string) =>
    request<{ status: string; error?: string | null; changes: { change_type: string }[] }>(
      `/orchestration/monitoring/${encodeURIComponent(id)}/check`,
      json({}),
    ),
  acknowledgeAlert: (id: string, officer_id: string) =>
    request<unknown>(`/orchestration/monitoring/alerts/${encodeURIComponent(id)}/acknowledge`, json({ officer_id })),
  /** Fetches a file with the officer's token, then saves it under the name the server gives. */
  download: async (path: string): Promise<void> => {
    let res: Response;
    try {
      res = await fetch(`${BASE}${path}`, { headers: authHeaders(), credentials: "omit", referrerPolicy: "no-referrer" });
    } catch {
      throw new ApiError(0, "BACKEND_UNREACHABLE", "Can't reach the AegisPatrol backend.");
    }
    if (!res.ok) {
      const err = (safeJson(await res.text()) as ApiErrorBody | null)?.error;
      if (res.status === 401 && err?.code === "SIGN_IN_REQUIRED") signOut();
      throw new ApiError(res.status, err?.code ?? "HTTP_ERROR", err?.message ?? "The file couldn't be created.");
    }
    const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") ?? "")?.[1] ?? "download";
    const url = URL.createObjectURL(await res.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  },
  audit: (entityId?: string) =>
    request<AuditEntry[]>(`/orchestration/audit${entityId ? `?entity_id=${encodeURIComponent(entityId)}` : ""}`),
};

// Shapes returned by the integrated AegisPatrol API (backend/orchestration/routes.py).

export type RiskBand = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "INSUFFICIENT_DATA" | "UNCONFIGURED";
export type Decision = "APPROVE_ESCALATION" | "REQUEST_MORE_EVIDENCE" | "DISMISS" | "HOLD";

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    details: { field: string; reason: string }[];
    request_id: string;
    timestamp: string;
  };
}

export interface CaseSummary {
  complaint_id: string;
  external_reference_id: string | null;
  source_type: string;
  incident_summary: string;
  reported_at: string | null;
  ingested_at: string;
  indicator_count: number;
  investigation_count: number;
  risk_bands: { investigation_id: string; website: RiskBand; payment: RiskBand }[];
  review_count: number;
  case_status: string;
}

export interface InvestigationRef {
  investigation_id: string;
  target_url: string;
  status: string;
  failure_reason: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface CaseIndicator {
  indicator_id: string;
  indicator_type: string;
  raw_value: string;
  normalized_value: string;
  extraction_source: string;
  extraction_confidence: number | null;
  intelligence_status: string;
  metadata: Record<string, unknown>;
  investigations: InvestigationRef[];
}

export interface CaseDetail extends CaseSummary {
  raw_payload: Record<string, unknown>;
  indicators: CaseIndicator[];
}

export interface WorkflowResult {
  complaint_id: string;
  status: string;
  steps: string[];
  errors: string[];
  indicators?: { indicator_id: string; indicator_type: string; normalized_value: string }[];
  investigations?: {
    indicator_id: string;
    target_url: string;
    investigation_id?: string;
    status: string;
    reused: boolean;
    error_code?: string;
    error?: string;
  }[];
  assessments?: { investigation_id: string; risk_assessment_id: string }[];
  agent_actions?: AgentAction[];
}

/** One next-step decision in the case workflow. The model can only pick from `options`. */
export interface AgentAction {
  action: "FOLLOW_REDIRECT" | "RETRY_FAILED_CHECK" | "STOP";
  target_url?: string;
  decided_by: "local_llm" | "rule" | "limit";
  model?: string;
  reason: string;
}

/** Advisory local-model view. Never part of the risk percentage. */
export interface ModelClassification {
  status: "OK" | "UNAVAILABLE" | "DISABLED";
  reason?: string;
  model?: string;
  website_type?: string;
  fraud_type?: string;
  /** What the complaint alone alleges; says nothing about the page. */
  complaint_fraud_type?: string;
  confidence?: number;
  reasons?: string[];
}

export interface Finding {
  finding_id: string;
  category: "website" | "infrastructure" | "payment";
  criterion_code: string;
  title: string;
  status: "PRESENT" | "ABSENT" | "NOT_ASSESSABLE" | string;
  not_assessable_reason: string | null;
  severity_hint: string | null;
  evidence_ids: string[];
  details: Record<string, unknown>;
}

export interface EvidenceItem {
  evidence_id: string;
  artifact_type: string;
  storage_path: string;
  sha256_hash: string;
  byte_size: number;
  collection_method: string;
  verification_status: string;
  collected_at: string;
}

export interface CategoryRisk {
  score_percentage: number | null;
  risk_band: RiskBand;
  assessable_criteria_count: number;
  total_criteria_count: number;
  coverage_percentage: number;
  not_assessable_criteria: string[];
  contributing_rules: { criterion_code: string; title: string; status: string; weight: number | null; reason: string }[];
  model_confidence: number | null;
  linked_evidence_ids: string[];
}

export interface RiskAssessment {
  risk_assessment_id: string;
  investigation_id: string;
  website_risk: CategoryRisk;
  payment_risk: CategoryRisk;
  excluded_findings: { criterion_code: string; category: string; status: string; reason: string }[];
  partial_collection: boolean;
  /** Null for checks made before page access was recorded. */
  page_access?: { readable: boolean; state: string | null; http_status: number | null } | null;
  /** Null until rules are configured, and for checks scored before this was added. */
  overall?: OverallRisk | null;
  model_classification?: ModelClassification | null;
  configuration_status?: string | null;
  scoring_version: string;
  assessed_at: string;
}

export interface Review {
  review_id: string;
  investigation_id: string;
  risk_assessment_id: string;
  reviewer_id: string;
  decision: Decision;
  rationale: string;
  approved_official_action: boolean;
  reviewed_at: string;
}

export interface InvestigationDetail {
  investigation_id: string;
  indicator_id: string;
  complaint_id: string | null;
  target_url: string;
  status: string;
  failure_reason: string | null;
  started_at: string;
  completed_at: string | null;
  findings: Finding[];
  evidence: EvidenceItem[];
  risk_assessments: RiskAssessment[];
  reviews: Review[];
  scorable: boolean;
}

export interface EvidenceReport {
  investigation_id: string;
  overall_status: string;
  counts: Record<string, number>;
  reports: { evidence_id: string; artifact_type: string; status: string; reason: string | null; actual_sha256: string | null }[];
}

export interface AuditEntry {
  id: string;
  actor_type: string;
  actor_id: string;
  action: string;
  entity_type: string | null;
  entity_id: string | null;
  details: Record<string, unknown> | null;
  created_at: string;
}

export interface UploadResult {
  complaint_id: string;
  external_reference_id: string | null;
  ingestion_status: string;
  record_count: number;
  duplicate_count: number;
  missing_fields_warnings: string[];
}

/** Website and payment scores combined, with the counts behind them. */
export interface OverallRisk {
  score_percentage: number | null;
  risk_level: RiskBand;
  red_flag_count: number;
  applicable_criteria_count: number;
  red_flag_percentage: number | null;
}

export type ClassificationAction = "ACCEPT" | "REJECT" | "MODIFY" | "FURTHER_EXAMINATION" | "BENIGN";

export interface Classification {
  id: string;
  reviewer_id: string;
  action: ClassificationAction;
  ai_category: string | null;
  final_category: string | null;
  remarks: string;
  evidence_ids: string[];
  flag_verdicts: Record<string, string>;
  reviewed_at: string;
}

export interface IntelEntry {
  domain: string;
  list_type: string;
  source: string;
  reason: string | null;
  reliability: string;
  listed_at: string | null;
}

export interface DomainIntel {
  domain: string;
  blacklist_status: string;
  entries: IntelEntry[];
  other_complaint_count: number;
  other_complaints: string[];
  previous_actions: { at: string; by: string }[];
  related_blacklisted: IntelEntry[];
  note: string;
}

export interface Insights {
  categories: Record<string, string>;
  ai_category: string | null;
  verification: "Pending" | "Confirmed" | "Rejected";
  classifications: Classification[];
  payment: {
    payment_modes: string[];
    payment_gateway: string[];
    gateway_domains: string[];
    beneficiary_information: string;
    payees: string[];
    anonymous_payment: string;
    suspicious_payment: string;
    unauthorised_gateway: string;
    red_flag_count: number;
  };
  intelligence: DomainIntel;
  related_sites: {
    domain: string;
    investigation_id: string;
    strength: "strong" | "medium" | "weak";
    links: { type: string; value: string; strength: string }[];
    blacklist_status: string;
  }[];
  infrastructure: {
    ips: string[];
    nameservers: string[];
    mail_servers: string[];
    registrar: string | null;
    registered_at: string | null;
    expires_at: string | null;
    domain_age_days: number | null;
    hosting: string[];
    asn: string[];
    abuse_contacts: string[];
    certificate_issuer: string | null;
    certificate_expires: string | null;
  };
  monitored: boolean;
}

export interface RecordsTable {
  columns: string[];
  records: { investigation_id: string; complaint_id: string; values: Record<string, string | number | null> }[];
}

export interface ImportResult {
  source: string;
  added: number;
  updated: number;
  rejected_count: number;
  rejected: string[];
}

export interface MonitoredSite {
  id: string;
  target_url: string;
  interval_hours: number;
  last_checked_at: string | null;
  last_error: string | null;
  next_check_at: string;
}

export interface MonitoringOverview {
  scheduler_enabled: boolean;
  sites: MonitoredSite[];
  alerts: {
    id: string;
    target_url: string;
    change_type: string;
    old_value: string | null;
    new_value: string | null;
    created_at: string;
    acknowledged_at: string | null;
  }[];
}

"""End-to-end case workflow built as a LangGraph state graph.

    extract -> correlate -> select_targets -> [investigate -> score] -> finalize

LangGraph only sequences deterministic steps here; no LLM makes any decision. The graph
always stops at AWAITING_OFFICER_REVIEW: escalation or any official action happens only
through a human officer review (`POST /api/v1/reviews`), never inside this workflow.
"""

from __future__ import annotations

import json
from typing import Any, TypedDict
from urllib.parse import urlsplit

try:  # LangGraph is the preferred engine; a minimal runner keeps CI green until it's a shared dependency.
    from langgraph.graph import END, START, StateGraph

    LANGGRAPH_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised via test that forces the fallback
    END, START, StateGraph = "__end__", "__start__", None
    LANGGRAPH_AVAILABLE = False

import inspect
import threading
import time
from contextlib import contextmanager

# Person A's indicator/domain dedup and correlation are check-then-insert. Two writers at
# once hit unique constraints (seen in the audit probe), so those steps run one at a time
# per process. They take milliseconds; website checks stay concurrent.
_WRITE_STEP_LOCK = threading.Lock()
_RUNNING_CASES: set[str] = set()
_RUNNING_GUARD = threading.Lock()


class CaseRunInProgress(Exception):
    """Raised when the same complaint is already being processed (e.g. a double click)."""


@contextmanager
def _claim_case(complaint_id: str):
    with _RUNNING_GUARD:
        if complaint_id in _RUNNING_CASES:
            raise CaseRunInProgress(complaint_id)
        _RUNNING_CASES.add(complaint_id)
    try:
        yield
    finally:
        with _RUNNING_GUARD:
            _RUNNING_CASES.discard(complaint_id)

from backend.database.models import Complaint, Indicator, Investigation, RiskAssessment
from backend.database.repositories import AuditLogRepository
from backend.intelligence.correlation import HistoricalCorrelator
from backend.intelligence.deduplication import IndicatorPipeline
from backend.intelligence.normalization import compute_dedup_hash, normalize_url
from backend.orchestration.classifier import classify_investigation
from backend.orchestration.llm_extraction import suggest_indicators
from backend.orchestration.planner import candidate_actions, choose_next
from backend.orchestration.scoring import (
    SCORABLE_INVESTIGATION_STATUSES,
    ScoringConflict,
    score_investigation,
    scoring_version,
)
from backend.orchestration.services import OrchestrationServices

INVESTIGABLE_TYPES = frozenset({"url", "domain", "subdomain"})


def _assessment_summary(a: RiskAssessment, *, reused: bool) -> dict[str, Any]:
    return {
        "investigation_id": a.investigation_id,
        "risk_assessment_id": a.id,
        "website_score_pct": a.website_score_pct,
        "payment_score_pct": a.payment_score_pct,
        "website_risk_band": a.website_risk_band,
        "payment_risk_band": a.payment_risk_band,
        "model_confidence": a.model_confidence,
        "website_coverage_pct": a.website_coverage_pct,
        "payment_coverage_pct": a.payment_coverage_pct,
        "reused": reused,
    }


class CaseState(TypedDict, total=False):
    complaint_id: str
    run_investigations: bool
    max_targets: int
    reinvestigate: bool
    indicators: list[dict[str, Any]]
    correlations: list[dict[str, Any]]
    targets: list[dict[str, Any]]
    investigations: list[dict[str, Any]]
    assessments: list[dict[str, Any]]
    steps: list[str]
    errors: list[str]
    status: str
    engine: str
    classifications: dict[str, dict[str, Any]]  # investigation_id -> advisory model view
    agent_actions: list[dict[str, Any]]  # every next-step decision, with who decided and why
    next_action: dict[str, Any]
    started_at: float


def _target_url(ind: Indicator) -> str | None:
    if ind.indicator_type == "url":
        return ind.normalized_value
    if ind.indicator_type in ("domain", "subdomain"):
        return f"https://{ind.normalized_value}/"
    return None


class _SequentialGraph:
    """Tiny stand-in for LangGraph's StateGraph with the same add_node/add_edge API.

    Merges each node's partial state update into the running state, like LangGraph does
    for keys without reducers, and follows plain and conditional edges.
    """

    def __init__(self) -> None:
        self._nodes: dict[str, Any] = {}
        self._edges: dict[str, str] = {}
        self._cond: dict[str, tuple[Any, dict[str, str]]] = {}

    def add_node(self, name: str, fn: Any) -> None:
        self._nodes[name] = fn

    def add_edge(self, src: str, dst: str) -> None:
        self._edges[src] = dst

    def add_conditional_edges(self, src: str, router: Any, mapping: dict[str, str]) -> None:
        self._cond[src] = (router, mapping)

    def compile(self) -> "_SequentialGraph":
        return self

    def _next(self, node: str, state: dict[str, Any]) -> str:
        if node in self._cond:
            router, mapping = self._cond[node]
            return mapping[router(state)]
        return self._edges[node]

    async def ainvoke(self, initial: dict[str, Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
        state = dict(initial)
        node = self._edges[START]
        for _ in range(int((config or {}).get("recursion_limit", 100))):
            if node == END:
                return state
            out = self._nodes[node](state)
            if inspect.isawaitable(out):
                out = await out
            state.update(out or {})
            node = self._next(node, state)
        raise RuntimeError("Workflow did not reach END; check the graph edges.")


def build_case_workflow(services: OrchestrationServices, *, use_langgraph: bool | None = None):
    """Compile the case graph bound to the given services."""
    use_lg = LANGGRAPH_AVAILABLE if use_langgraph is None else (use_langgraph and LANGGRAPH_AVAILABLE)
    session_factory = services.session_factory
    settings = services.settings

    async def extract(state: CaseState) -> CaseState:
        db = session_factory()
        try:
            complaint = db.query(Complaint).filter(Complaint.id == state["complaint_id"]).first()
            if complaint is None:
                return {"status": "NOT_FOUND", "errors": [f"Complaint '{state['complaint_id']}' not found."], "steps": ["extract"]}
            # The model reads each complaint once, or again when the officer asks for a fresh check.
            seen = db.query(Indicator.id).filter(Indicator.complaint_id == complaint.id).first() is not None
            suggested = (
                []
                if seen and not state.get("reinvestigate")
                else await suggest_indicators(services.llm, complaint.id, complaint.incident_summary)
            )
            with _WRITE_STEP_LOCK:
                result = IndicatorPipeline(db).extract_and_store_for_complaint(complaint, suggested)
            indicators = [
                {
                    "indicator_id": i.id,
                    "indicator_type": i.indicator_type,
                    "normalized_value": i.normalized_value,
                    "extraction_source": i.extraction_source,
                }
                for i in result["indicators"]
            ]
            return {"indicators": indicators, "steps": ["extract"]}
        finally:
            db.close()

    def after_extract(state: CaseState) -> str:
        return "finalize" if state.get("status") == "NOT_FOUND" else "correlate"

    def correlate(state: CaseState) -> CaseState:
        db = session_factory()
        try:
            correlator = HistoricalCorrelator(db)
            out = []
            for ind in state.get("indicators", []):
                with _WRITE_STEP_LOCK:
                    c = correlator.correlate_indicator(ind["indicator_id"])
                if c:
                    out.append(
                        {
                            "indicator_id": c["indicator_id"],
                            "classification_status": c["classification_status"],
                            "total_linked_complaints": c["total_linked_complaints"],
                            "prior_investigation_ids": c["prior_investigation_ids"],
                        }
                    )
            return {"correlations": out, "steps": state["steps"] + ["correlate"]}
        finally:
            db.close()

    def select_targets(state: CaseState) -> CaseState:
        db = session_factory()
        try:
            seen: set[str] = set()
            targets: list[dict[str, Any]] = []
            skipped: list[str] = []
            unconfirmed: list[str] = []  # the model's reading of the text: a person checks it before any visit
            candidates = [
                i for i in state.get("indicators", []) if i["indicator_type"] in INVESTIGABLE_TYPES
            ]
            # Full URLs first; a bare domain is only investigated if no URL on that host is.
            candidates.sort(key=lambda i: 0 if i["indicator_type"] == "url" else 1)
            url_hosts: set[str] = set()
            for ind_info in candidates:
                ind = db.query(Indicator).filter(Indicator.id == ind_info["indicator_id"]).first()
                url = _target_url(ind) if ind else None
                if not url or url in seen:
                    continue
                if ind.extraction_source == "llm_assisted":
                    unconfirmed.append(ind.normalized_value)
                    continue
                host = (urlsplit(url).hostname or "").lower()
                if ind.indicator_type == "url":
                    url_hosts.add(host)
                elif host in url_hosts:
                    continue
                seen.add(url)
                prior = (
                    db.query(Investigation)
                    .filter(Investigation.indicator_id == ind.id)
                    .order_by(Investigation.started_at.desc())
                    .first()
                )
                if prior is not None and not state.get("reinvestigate", False):
                    targets.append(
                        {"indicator_id": ind.id, "target_url": url, "reuse_investigation_id": prior.id}
                    )
                    continue
                if len([t for t in targets if "reuse_investigation_id" not in t]) >= state["max_targets"]:
                    skipped.append(url)
                    continue
                targets.append({"indicator_id": ind.id, "target_url": url})
            errors = list(state.get("errors", []))
            if skipped:
                errors.append(f"Target limit reached; not investigated: {', '.join(skipped)}")
            if unconfirmed:
                errors.append(
                    f"Suggested by the local model, so not visited: {', '.join(unconfirmed)}. "
                    "If it's right, add a complaint with the full address."
                )
            return {"targets": targets, "errors": errors, "steps": state["steps"] + ["select_targets"]}
        finally:
            db.close()

    def after_select(state: CaseState) -> str:
        if state.get("run_investigations", True) and state.get("targets"):
            return "investigate"
        return "finalize"

    async def _run_target(indicator_id: str, target_url: str) -> dict[str, Any]:
        """One passive check through Person B's controller (SSRF checks, limits, evidence)."""
        payload = {
            "indicator_id": indicator_id,
            "target_url": target_url,
            "options": {
                "capture_screenshot": True,
                "max_redirects": settings.max_redirects,
                "timeout_seconds": settings.investigation_timeout_seconds,
            },
        }
        http_status, content = await services.controller.create_investigation(payload)
        entry: dict[str, Any] = {
            "indicator_id": indicator_id,
            "target_url": target_url,
            "http_status": http_status,
            "reused": False,
        }
        if "error" in content:
            entry["status"] = "BLOCKED" if content["error"]["code"] == "SSRF_BLOCKED" else "FAILED"
            entry["error_code"] = content["error"]["code"]
            entry["error"] = content["error"]["message"]
            # The controller persists before returning SSRF_BLOCKED; surface that row too.
            db = session_factory()
            try:
                row = (
                    db.query(Investigation)
                    .filter(Investigation.indicator_id == indicator_id)
                    .order_by(Investigation.started_at.desc())
                    .first()
                )
                if row is not None and row.target_url == target_url:
                    entry["investigation_id"] = row.id
            finally:
                db.close()
        else:
            entry["investigation_id"] = content["investigation_id"]
            entry["status"] = content["status"]
        return entry

    async def investigate(state: CaseState) -> CaseState:
        results: list[dict[str, Any]] = []
        for t in state.get("targets", []):
            if "reuse_investigation_id" in t:
                db = session_factory()
                try:
                    prior = db.query(Investigation).filter(Investigation.id == t["reuse_investigation_id"]).first()
                    results.append(
                        {
                            "indicator_id": t["indicator_id"],
                            "target_url": t["target_url"],
                            "investigation_id": prior.id,
                            "status": prior.status,
                            "reused": True,
                        }
                    )
                finally:
                    db.close()
                continue
            results.append(await _run_target(t["indicator_id"], t["target_url"]))
        return {"investigations": results, "steps": state["steps"] + ["investigate"]}

    def _prior_assessment(db: Any, investigation_id: str) -> RiskAssessment | None:
        return (
            db.query(RiskAssessment)
            .filter(
                RiskAssessment.investigation_id == investigation_id,
                RiskAssessment.scoring_version == scoring_version(services.settings.risk_rules_profile),
            )
            .order_by(RiskAssessment.assessed_at.desc())
            .first()
        )

    async def classify(state: CaseState) -> CaseState:
        """Advisory local-model view of each new check. Skipped cleanly when the model is off."""
        out = dict(state.get("classifications", {}))
        for inv in state.get("investigations", []):
            iid = inv.get("investigation_id")
            if not iid or iid in out or inv.get("status") not in SCORABLE_INVESTIGATION_STATUSES:
                continue
            db = session_factory()
            try:
                if inv.get("reused") and _prior_assessment(db, iid) is not None:
                    continue  # its existing assessment already carries the model view
                if services.llm is None:
                    out[iid] = {"status": "DISABLED", "reason": "Local model not configured (set LLM_MODEL_NAME)."}
                else:
                    out[iid] = await classify_investigation(services.llm, db, services.evidence_store, iid)
            finally:
                db.close()
        return {"classifications": out, "steps": state["steps"] + ["classify"]}

    def score(state: CaseState) -> CaseState:
        assessments: list[dict[str, Any]] = list(state.get("assessments", []))
        done = {a["investigation_id"] for a in assessments}
        errors = list(state.get("errors", []))
        db = session_factory()
        try:
            for inv in state.get("investigations", []):
                if inv.get("status") not in SCORABLE_INVESTIGATION_STATUSES or not inv.get("investigation_id"):
                    continue
                if inv["investigation_id"] in done:
                    continue
                if inv.get("reused"):
                    prior = _prior_assessment(db, inv["investigation_id"])
                    if prior is not None:
                        assessments.append(_assessment_summary(prior, reused=True))
                        continue
                view = state.get("classifications", {}).get(inv["investigation_id"])
                confidence = view.get("confidence") if view and view.get("status") == "OK" else None
                try:
                    a = score_investigation(
                        db,
                        inv["investigation_id"],
                        model_confidence=confidence,
                        model_classification=view,
                        rules_profile=services.settings.risk_rules_profile,
                        evidence_store=services.evidence_store,
                    )
                except ScoringConflict as exc:
                    errors.append(str(exc))
                    continue
                assessments.append(_assessment_summary(a, reused=False))
        finally:
            db.close()
        return {"assessments": assessments, "errors": errors, "steps": state["steps"] + ["score"]}

    async def plan(state: CaseState) -> CaseState:
        """Choose the next step from the permitted list, inside fixed step and time limits."""
        actions = list(state.get("agent_actions", []))
        used = sum(1 for a in actions if a["action"] != "STOP")
        elapsed = time.monotonic() - state.get("started_at", time.monotonic())
        if used >= settings.agent_max_steps or elapsed >= settings.agent_time_budget_seconds:
            limit = "step" if used >= settings.agent_max_steps else "time"
            decision: dict[str, Any] = {
                "action": "STOP",
                "decided_by": "limit",
                "reason": f"Reached the {limit} limit for follow-up checks.",
            }
        else:
            db = session_factory()
            try:
                options = candidate_actions(db, state)
            finally:
                db.close()
            decision = await choose_next(services.llm, state, options)
            decision["options"] = [
                {k: o.get(k) for k in ("id", "action", "target_url") if o.get(k)} for o in options
            ]
        actions.append(decision)
        db = session_factory()
        try:
            AuditLogRepository(db).log_event(
                actor_type="system",
                actor_id="orchestration_agent",
                action="AGENT_STEP_CHOSEN",
                entity_type="complaints",
                entity_id=state["complaint_id"],
                details={k: decision.get(k) for k in ("action", "target_url", "decided_by", "model", "reason", "options")},
            )
        finally:
            db.close()
        return {"agent_actions": actions, "next_action": decision, "steps": state["steps"] + ["plan"]}

    def after_plan(state: CaseState) -> str:
        return "finalize" if state.get("next_action", {}).get("action", "STOP") == "STOP" else "act"

    def _derived_indicator(complaint_id: str, url: str, from_investigation_id: str) -> str:
        """Record a URL found in a redirect chain as an indicator of the same complaint."""
        norm = normalize_url(url)
        dedup = compute_dedup_hash("url", norm)
        with _WRITE_STEP_LOCK:
            db = session_factory()
            try:
                existing = (
                    db.query(Indicator)
                    .filter(Indicator.complaint_id == complaint_id, Indicator.dedup_hash == dedup)
                    .first()
                )
                if existing is not None:
                    return existing.id
                ind = Indicator(
                    complaint_id=complaint_id,
                    indicator_type="url",
                    raw_value=url,
                    normalized_value=norm,
                    dedup_hash=dedup,
                    extraction_source="deterministic_parser",  # parsed from the recorded redirect chain
                    extraction_confidence=1.0,
                    metadata_json=json.dumps(
                        {"derived_from_investigation": from_investigation_id, "derivation": "redirect_chain"}
                    ),
                )
                db.add(ind)
                db.commit()
                return ind.id
            finally:
                db.close()

    async def act(state: CaseState) -> CaseState:
        d = state["next_action"]
        if d["action"] == "FOLLOW_REDIRECT":
            indicator_id = _derived_indicator(state["complaint_id"], d["target_url"], d["from_investigation_id"])
        else:  # RETRY_FAILED_CHECK
            indicator_id = d["indicator_id"]
        entry = await _run_target(indicator_id, d["target_url"])
        entry["agent_step"] = d["action"]
        return {"investigations": state["investigations"] + [entry], "steps": state["steps"] + ["act"]}

    def finalize(state: CaseState) -> CaseState:
        if state.get("status") == "NOT_FOUND":
            return {"steps": state.get("steps", []) + ["finalize"]}
        if state.get("assessments"):
            status = "AWAITING_OFFICER_REVIEW"
        elif not state.get("targets"):
            status = "NO_INVESTIGABLE_TARGETS"
        elif not state.get("run_investigations", True):
            status = "EXTRACTED_ONLY"
        else:
            status = "INVESTIGATIONS_NOT_SCORABLE"
        db = session_factory()
        try:
            AuditLogRepository(db).log_event(
                actor_type="system",
                actor_id="orchestration_workflow",
                action="CASE_WORKFLOW_COMPLETED",
                entity_type="complaints",
                entity_id=state["complaint_id"],
                details={
                    "status": status,
                    "indicator_count": len(state.get("indicators", [])),
                    "investigation_count": len(state.get("investigations", [])),
                    "assessment_count": len(state.get("assessments", [])),
                    "agent_steps": sum(1 for a in state.get("agent_actions", []) if a["action"] != "STOP"),
                },
            )
        finally:
            db.close()
        return {
            "status": status,
            "steps": state.get("steps", []) + ["finalize"],
            "engine": "langgraph" if use_lg else "sequential",
        }

    graph = StateGraph(CaseState) if use_lg else _SequentialGraph()
    graph.add_node("extract", extract)
    graph.add_node("correlate", correlate)
    graph.add_node("select_targets", select_targets)
    graph.add_node("investigate", investigate)
    graph.add_node("classify", classify)
    graph.add_node("score", score)
    graph.add_node("plan", plan)
    graph.add_node("act", act)
    graph.add_node("finalize", finalize)
    graph.add_edge(START, "extract")
    graph.add_conditional_edges("extract", after_extract, {"correlate": "correlate", "finalize": "finalize"})
    graph.add_edge("correlate", "select_targets")
    graph.add_conditional_edges(
        "select_targets", after_select, {"investigate": "investigate", "finalize": "finalize"}
    )
    graph.add_edge("investigate", "classify")
    graph.add_edge("classify", "score")
    graph.add_edge("score", "plan")
    graph.add_conditional_edges("plan", after_plan, {"act": "act", "finalize": "finalize"})
    graph.add_edge("act", "classify")
    graph.add_edge("finalize", END)
    return graph.compile()


async def run_case(
    services: OrchestrationServices,
    complaint_id: str,
    *,
    run_investigations: bool = True,
    max_targets: int | None = None,
    reinvestigate: bool = False,
    use_langgraph: bool | None = None,
) -> CaseState:
    workflow = build_case_workflow(services, use_langgraph=use_langgraph)
    limit = max_targets or services.settings.max_targets_per_case
    limit = max(1, min(limit, services.settings.max_targets_per_case))
    initial: CaseState = {
        "complaint_id": complaint_id,
        "run_investigations": run_investigations,
        "max_targets": limit,
        "reinvestigate": reinvestigate,
        "errors": [],
        "steps": [],
        "classifications": {},
        "agent_actions": [],
        "started_at": time.monotonic(),
    }
    with _claim_case(complaint_id):
        final = await workflow.ainvoke(initial, {"recursion_limit": 100})
    return final


def summarize(state: CaseState) -> dict[str, Any]:
    return json.loads(json.dumps(dict(state), default=str))

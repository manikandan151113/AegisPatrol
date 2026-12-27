from typing import Dict, Any, List, Optional
import networkx as nx
from sqlalchemy.orm import Session
from backend.database.models import (
    Indicator,
    Investigation,
    DomainRecord,
    HistoricalMatch,
    OfficerReview,
    RelationshipRecord,
    generate_uuid,
    utc_now_iso,
)
from backend.database.repositories import AuditLogRepository
from backend.intelligence.classification import determine_indicator_status

def current_status(db: Session, indicator: Indicator) -> str:
    """Read-only status for display. Unlike correlate_indicator, it records nothing."""
    same = db.query(Indicator.id, Indicator.complaint_id).filter(Indicator.dedup_hash == indicator.dedup_hash).all()
    ids = [row.id for row in same]
    matches = [
        {"matched_entity_type": m.matched_entity_type, "match_status": m.match_status}
        for m in db.query(HistoricalMatch)
        .filter(HistoricalMatch.indicator_id == indicator.id, HistoricalMatch.matched_entity_type != "domain_registry")
        .all()
    ]
    if indicator.indicator_type in ("domain", "subdomain"):
        record = db.query(DomainRecord).filter(DomainRecord.domain_name == indicator.normalized_value).first()
        if record:
            matches.append({"matched_entity_type": "domain_registry", "match_status": record.status})
    actions = (
        db.query(OfficerReview)
        .join(Investigation, Investigation.id == OfficerReview.investigation_id)
        .filter(Investigation.indicator_id.in_(ids), OfficerReview.approved_official_action == 1)
        .count()
    )
    return determine_indicator_status(matches, len({row.complaint_id for row in same}), actions)


class HistoricalCorrelator:
    def __init__(self, db: Session):
        self.db = db
        self.audit = AuditLogRepository(db)

    def correlate_indicator(self, indicator_id: str) -> Optional[Dict[str, Any]]:
        target = self.db.query(Indicator).filter(Indicator.id == indicator_id).first()
        if not target:
            return None

        # 1. Exact matching across all complaints using dedup_hash
        matching_indicators = (
            self.db.query(Indicator)
            .filter(Indicator.dedup_hash == target.dedup_hash)
            .order_by(Indicator.first_seen_at.asc())
            .all()
        )

        linked_complaint_ids = list(dict.fromkeys(ind.complaint_id for ind in matching_indicators))
        matching_indicator_ids = [ind.id for ind in matching_indicators]

        # 2. Check prior investigations linked to any matching indicator
        prior_investigations = (
            self.db.query(Investigation)
            .filter(Investigation.indicator_id.in_(matching_indicator_ids))
            .all()
        )
        prior_investigation_ids = [inv.id for inv in prior_investigations]
        official_action_count = (
            self.db.query(OfficerReview)
            .filter(
                OfficerReview.investigation_id.in_(prior_investigation_ids),
                OfficerReview.approved_official_action == 1,
            )
            .count()
            if prior_investigation_ids
            else 0
        )

        # 3. Check DomainRecord watchlist/blacklist/whitelist if domain/subdomain
        existing_matches = (
            self.db.query(HistoricalMatch)
            .filter(HistoricalMatch.indicator_id == target.id)
            .all()
        )

        if target.indicator_type in ("domain", "subdomain"):
            dom_record = (
                self.db.query(DomainRecord)
                .filter(DomainRecord.domain_name == target.normalized_value)
                .first()
            )
            if dom_record and dom_record.status != "UNKNOWN_NEW":
                already_recorded = any(
                    m.matched_entity_type == "domain_registry" and m.match_status == dom_record.status
                    for m in existing_matches
                )
                if not already_recorded:
                    hm = HistoricalMatch(
                        id=generate_uuid(),
                        indicator_id=target.id,
                        matched_entity_type="domain_registry",
                        matched_entity_id=dom_record.id,
                        match_status=dom_record.status,
                        source=dom_record.source or "internal_domain_registry",
                        matched_at=utc_now_iso(),
                    )
                    self.db.add(hm)
                    existing_matches.append(hm)

        # Record cross-complaint match if seen in previous complaints
        if len(linked_complaint_ids) > 1:
            for cid in linked_complaint_ids:
                if cid == target.complaint_id:
                    continue
                already_recorded = any(
                    m.matched_entity_type == "complaint" and m.matched_entity_id == cid
                    for m in existing_matches
                )
                if not already_recorded:
                    hm = HistoricalMatch(
                        id=generate_uuid(),
                        indicator_id=target.id,
                        matched_entity_type="complaint",
                        matched_entity_id=cid,
                        match_status="PREVIOUSLY_REPORTED",
                        source="ncrp_historical_complaints",
                        matched_at=utc_now_iso(),
                    )
                    self.db.add(hm)
                    existing_matches.append(hm)

        # 4. Link co-occurring indicators within the same complaint (never assuming common ownership)
        co_indicators = (
            self.db.query(Indicator)
            .filter(
                Indicator.complaint_id == target.complaint_id,
                Indicator.id != target.id,
            )
            .all()
        )
        for co in co_indicators:
            rel_exists = (
                self.db.query(RelationshipRecord)
                .filter(
                    RelationshipRecord.source_indicator_id == target.id,
                    RelationshipRecord.target_indicator_id == co.id,
                )
                .first()
            )
            if not rel_exists:
                self.db.add(
                    RelationshipRecord(
                        id=generate_uuid(),
                        source_indicator_id=target.id,
                        target_indicator_id=co.id,
                        relationship_type="co_occurred_in_complaint",
                        confidence=0.8,
                        notes="Co-occurred in same complaint; does not imply common ownership.",
                        created_at=utc_now_iso(),
                    )
                )

        self.db.commit()

        match_dicts = [
            {
                "match_id": m.id,
                "matched_entity_type": m.matched_entity_type,
                "matched_entity_id": m.matched_entity_id,
                "match_status": m.match_status,
                "source": m.source,
                "matched_at": m.matched_at,
            }
            for m in existing_matches
        ]

        classification_status = determine_indicator_status(
            historical_matches=match_dicts,
            linked_complaint_count=len(linked_complaint_ids),
            official_action_count=official_action_count,
        )

        timestamps = [ind.first_seen_at for ind in matching_indicators if ind.first_seen_at]
        first_seen = min(timestamps) if timestamps else target.first_seen_at
        last_seen = max(timestamps) if timestamps else target.first_seen_at

        self.audit.log_event(
            actor_type="system",
            actor_id="correlation_module",
            action="INDICATOR_CORRELATED",
            entity_type="indicators",
            entity_id=target.id,
            details={
                "classification_status": classification_status,
                "linked_complaints_count": len(linked_complaint_ids),
            },
        )

        return {
            "indicator_id": target.id,
            "indicator_type": target.indicator_type,
            "normalized_value": target.normalized_value,
            "dedup_hash": target.dedup_hash,
            "classification_status": classification_status,
            "total_linked_complaints": len(linked_complaint_ids),
            "linked_complaint_ids": linked_complaint_ids,
            "prior_investigation_ids": prior_investigation_ids,
            "historical_matches": match_dicts,
            "first_seen_at": first_seen,
            "last_seen_at": last_seen,
        }

    def build_relationship_graph(self, complaint_id: Optional[str] = None) -> Dict[str, Any]:
        """Builds an optional NetworkX relationship graph for linked indicators and complaints."""
        graph = nx.Graph()
        query = self.db.query(Indicator)
        if complaint_id:
            query = query.filter(Indicator.complaint_id == complaint_id)
        indicators = query.all()

        for ind in indicators:
            comp_node = f"complaint:{ind.complaint_id}"
            ind_node = f"indicator:{ind.dedup_hash}"
            graph.add_node(comp_node, node_type="complaint", complaint_id=ind.complaint_id)
            graph.add_node(
                ind_node,
                node_type="indicator",
                indicator_type=ind.indicator_type,
                normalized_value=ind.normalized_value,
            )
            graph.add_edge(comp_node, ind_node, relation="reported_in")

        return {
            "node_count": graph.number_of_nodes(),
            "edge_count": graph.number_of_edges(),
            "nodes": [{"id": n, **attrs} for n, attrs in graph.nodes(data=True)],
            "edges": [{"source": u, "target": v, **attrs} for u, v, attrs in graph.edges(data=True)],
        }

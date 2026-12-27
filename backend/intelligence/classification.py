from typing import List, Dict, Any

# Priority order for assigning intelligence status. A whitelisted domain that also appears in
# complaints (a bank's real site, say) stays whitelisted.
STATUS_PRIORITY = {
    "BLACKLISTED": 1,
    "PREVIOUSLY_ACTIONED": 2,
    "UNDER_MONITORING": 3,
    "WHITELISTED": 4,
    "PREVIOUSLY_REPORTED": 5,
    "UNKNOWN_NEW": 6,
}


def _match_status(match: Dict[str, Any]) -> str:
    # Being named in another complaint means "reported". Older rows stored it as UNDER_MONITORING.
    if match.get("matched_entity_type") == "complaint":
        return "PREVIOUSLY_REPORTED"
    return match.get("match_status") or "UNKNOWN_NEW"


def determine_indicator_status(
    historical_matches: List[Dict[str, Any]],
    linked_complaint_count: int,
    official_action_count: int = 0,
) -> str:
    """
    Status of an indicator from recorded intelligence only.

    PREVIOUSLY_ACTIONED needs an officer-approved official action. A website check by this
    platform is not an action and never changes the status.
    """
    statuses = [_match_status(m) for m in historical_matches]
    if official_action_count > 0:
        statuses.append("PREVIOUSLY_ACTIONED")
    if linked_complaint_count > 1:
        statuses.append("PREVIOUSLY_REPORTED")
    known = [s for s in statuses if s in STATUS_PRIORITY]
    return min(known, key=STATUS_PRIORITY.__getitem__) if known else "UNKNOWN_NEW"

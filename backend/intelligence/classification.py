from typing import List, Dict, Any

# Priority order for assigning intelligence status
STATUS_PRIORITY = {
    "BLACKLISTED": 1,
    "PREVIOUSLY_ACTIONED": 2,
    "UNDER_MONITORING": 3,
    "WHITELISTED": 4,
    "UNKNOWN_NEW": 5,
}

def determine_indicator_status(
    historical_matches: List[Dict[str, Any]],
    linked_complaint_count: int,
    prior_investigation_count: int,
) -> str:
    """
    Determines the intelligence classification status of an indicator based on
    historical records, blacklists/whitelists, and prior investigations.
    """
    if historical_matches:
        sorted_matches = sorted(
            historical_matches,
            key=lambda m: STATUS_PRIORITY.get(m.get("match_status", "UNKNOWN_NEW"), 99),
        )
        top_status = sorted_matches[0].get("match_status")
        if top_status in STATUS_PRIORITY and top_status != "UNKNOWN_NEW":
            return top_status

    if prior_investigation_count > 0:
        return "PREVIOUSLY_ACTIONED"

    if linked_complaint_count > 1:
        return "UNDER_MONITORING"

    return "UNKNOWN_NEW"


from uuid import UUID
from typing import Any

from gateway import evaluate_access_request

DEMO_SCENARIOS = {
    "normal": {
        "new_device": False,
        "unusual_ip": False,
        "unusual_location": False,
        "unusual_time": False,
        "failed_verification": False,
        "high_request_count": False,
        "sensitive_page_access": False,
        "different_browser": False,
        "multiple_locations": False,
    },
    "suspicious": {
        "new_device": True,
        "unusual_ip": True,
        "unusual_location": True,
        "unusual_time": False,
        "failed_verification": False,
        "high_request_count": True,
        "sensitive_page_access": True,
        "different_browser": True,
        "multiple_locations": False,
    },
    "high_risk": {
        "new_device": True,
        "unusual_ip": True,
        "unusual_location": True,
        "unusual_time": True,
        "failed_verification": True,
        "high_request_count": True,
        "sensitive_page_access": True,
        "different_browser": True,
        "multiple_locations": True,
    },
}

def run_demo_scenario(
    connection: Any,
    organisation_id: UUID,
    session_id: UUID,
    scenario: str,
) -> dict:
    """
    Run a risk evaluation against an existing session.

    Scenarios:
    normal, suspicious, high_risk
    """

    if scenario not in DEMO_SCENARIOS:
        raise ValueError(
            "Scenario must be normal, suspicious, or high_risk"
        )

    result = evaluate_access_request(
        connection=connection,
        organisation_id=organisation_id,
        session_id=session_id,
        signals=DEMO_SCENARIOS[scenario],
        event_type=f"demo_{scenario}_access",
    )

    return {
        "scenario": scenario,
        "description": "AdaptiveTrust demonstration scenario",
        "gateway_result": result,
    }
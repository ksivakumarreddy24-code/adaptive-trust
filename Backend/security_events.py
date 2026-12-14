"""Centralised security event recording for AdaptiveTrust.

Two event streams are supported:

* ``record_security_event`` writes to the tenant-scoped ``security_events``
  table. It is called by the gateway and by every authenticated administrative
  action. ``organisation_id`` may be ``None`` for pre-authentication incidents
  (failed login, OTP abuse, application submission, invitation replay) since
  migration 016 made the column nullable.

* ``record_platform_event`` writes to ``platform_admin_security_events`` for
  actions performed by Platform Super Admins (application review, organisation
  suspend/reactivate, platform login). These events must never be mingled with
  a tenant's event stream.

Both helpers:
* never persist OTP values, password hashes, raw tokens, or PHI;
* accept a free-form ``details`` dict that is serialised to JSONB;
* leave transaction control to the caller (no implicit commit).
"""

from __future__ import annotations

import json
import logging
from ipaddress import ip_address
from typing import Any
from uuid import UUID

logger = logging.getLogger(__name__)

_ALLOWED_DECISIONS = {
    "allow",
    "monitor",
    "step_up",
    "restrict",
    "deny",
    "revoke",
}

_ALLOWED_PLATFORM_OUTCOMES = {"success", "failure", "denied", "error"}


def _safe_details(details: dict | None) -> str:
    """Serialise details, redacting any obviously sensitive keys."""
    if not details:
        return "{}"
    redacted = dict(details)
    for key in list(redacted):
        lower = key.lower()
        if any(s in lower for s in ("password", "token", "secret", "otp", "code", "private")):
            redacted[key] = "[redacted]"
    return json.dumps(redacted, default=str)


def _normalise_ip(ip: str | None) -> Any:
    if not ip:
        return None
    try:
        return ip_address(ip)
    except ValueError:
        return None


def record_security_event(
    connection: Any,
    organisation_id: UUID | None,
    event_type: str,
    risk_score: int,
    decision: str,
    user_id: UUID | None = None,
    device_id: UUID | None = None,
    session_id: UUID | None = None,
    details: dict | None = None,
) -> None:
    """Save a tenant-scoped (or pre-auth) security event.

    The caller manages the database transaction. ``organisation_id`` may be
    ``None`` for pre-authentication events (failed login, OTP abuse, etc.).
    """

    if risk_score is None:
        risk_score = 0
    if not 0 <= int(risk_score) <= 100:
        raise ValueError("Risk score must be between 0 and 100")

    if decision not in _ALLOWED_DECISIONS:
        raise ValueError("Invalid security decision")

    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO security_events (
                organisation_id,
                user_id,
                device_id,
                session_id,
                event_type,
                risk_score,
                decision,
                details
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
            """,
            (
                organisation_id,
                user_id,
                device_id,
                session_id,
                event_type,
                int(risk_score),
                decision,
                _safe_details(details),
            ),
        )


def record_platform_event(
    connection: Any,
    event_type: str,
    outcome: str,
    platform_admin_id: UUID | None = None,
    organisation_id: UUID | None = None,
    application_id: UUID | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
    details: dict | None = None,
) -> None:
    """Record a Platform Super Admin action.

    These events live in ``platform_admin_security_events`` and never appear
    in any tenant's security event feed.
    """
    if outcome not in _ALLOWED_PLATFORM_OUTCOMES:
        raise ValueError("Invalid platform event outcome")

    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO platform_admin_security_events (
                platform_admin_id, organisation_id, application_id,
                event_type, outcome, ip, user_agent, details
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
            """,
            (
                platform_admin_id,
                organisation_id,
                application_id,
                event_type,
                outcome,
                _normalise_ip(ip),
                (user_agent or "")[:1000],
                _safe_details(details),
            ),
        )


def record_pre_auth_event(
    connection: Any,
    event_type: str,
    decision: str = "deny",
    risk_score: int = 0,
    organisation_id: UUID | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
    details: dict | None = None,
) -> None:
    """Convenience wrapper for pre-authentication incidents.

    Stores the IP and a redacted user-agent inside ``details`` so the row
    itself stays compatible with the existing ``security_events`` schema
    (which has no dedicated ip/user_agent columns for tenant events).
    """
    enriched = dict(details or {})
    if ip:
        enriched.setdefault("ip", ip)
    if user_agent:
        enriched.setdefault("user_agent", user_agent[:200])
    record_security_event(
        connection=connection,
        organisation_id=organisation_id,
        event_type=event_type,
        risk_score=risk_score,
        decision=decision,
        user_id=None,
        device_id=None,
        session_id=None,
        details=enriched,
    )


def get_recent_security_events(
    connection: Any,
    organisation_id: UUID,
    limit: int = 20,
) -> list[dict]:
    """Return recent security events for one organisation."""

    limit = max(1, min(limit, 100))

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                id,
                event_type,
                risk_score,
                decision,
                details,
                created_at,
                user_id,
                device_id,
                session_id
            FROM security_events
            WHERE organisation_id = %s
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (organisation_id, limit),
        )

        rows = cursor.fetchall()

    return [
        {
            "id": str(row[0]),
            "event_type": row[1],
            "risk_score": row[2],
            "decision": row[3],
            "details": row[4],
            "created_at": row[5].isoformat() if row[5] else None,
            "user_id": str(row[6]) if row[6] else None,
            "device_id": str(row[7]) if row[7] else None,
            "session_id": str(row[8]) if row[8] else None,
        }
        for row in rows
    ]


def get_recent_platform_events(
    connection: Any,
    limit: int = 50,
) -> list[dict]:
    """Return recent platform-admin events (most recent first)."""
    limit = max(1, min(limit, 200))
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT id, platform_admin_id, organisation_id, application_id,
                   event_type, outcome, ip, user_agent, details, created_at
            FROM platform_admin_security_events
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (limit,),
        )
        rows = cursor.fetchall()
    return [
        {
            "id": str(row[0]),
            "platform_admin_id": str(row[1]) if row[1] else None,
            "organisation_id": str(row[2]) if row[2] else None,
            "application_id": str(row[3]) if row[3] else None,
            "event_type": row[4],
            "outcome": row[5],
            "ip": str(row[6]) if row[6] else None,
            "user_agent": row[7],
            "details": row[8],
            "created_at": row[9].isoformat() if row[9] else None,
        }
        for row in rows
    ]

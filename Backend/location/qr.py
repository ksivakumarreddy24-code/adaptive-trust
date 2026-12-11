
"""Secure one-time QR check-in for organisation locations."""

import hashlib
import secrets
from uuid import UUID

from fastapi import HTTPException


def _hash_token(token: str) -> str:
    """Hash a QR token before storing or looking it up."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_qr_token(
    connection,
    organisation_id: UUID,
    zone_id: UUID,
    created_by: UUID,
    lifetime_minutes: int,
) -> dict:
    """Create a short-lived QR token for a zone in the same organisation."""

    if not 1 <= lifetime_minutes <= 15:
        raise HTTPException(
            status_code=422,
            detail="QR token lifetime must be between 1 and 15 minutes",
        )

    with connection.cursor() as cursor:
        # Confirm that the zone belongs to this organisation.
        cursor.execute(
            """
            SELECT id
            FROM location_zones
            WHERE organisation_id = %s
              AND id = %s
            """,
            (organisation_id, zone_id),
        )
        if cursor.fetchone() is None:
            raise HTTPException(status_code=404, detail="Location zone not found")

        # The raw token is returned once. Only its SHA-256 hash is stored.
        qr_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(qr_token)

        cursor.execute(
            """
            INSERT INTO location_qr_tokens (
                organisation_id,
                zone_id,
                token_hash,
                created_by,
                expires_at
            )
            VALUES (
                %s, %s, %s, %s,
                CURRENT_TIMESTAMP + (%s * INTERVAL '1 minute')
            )
            RETURNING expires_at
            """,
            (
                organisation_id,
                zone_id,
                token_hash,
                created_by,
                lifetime_minutes,
            ),
        )
        row = cursor.fetchone()

    return {
        "qr_token": qr_token,
        "zone_id": str(zone_id),
        "expires_at": row[0].isoformat(),
        "lifetime_minutes": lifetime_minutes,
        "message": "QR token created. Keep this token private.",
    }


def redeem_qr_token(
    connection,
    organisation_id: UUID,
    user_id: UUID,
    session_id: UUID,
    qr_token: str,
) -> dict:
    """Redeem a QR token once and record the user's floor/zone check-in."""

    if not qr_token or len(qr_token) > 200:
        raise HTTPException(status_code=400, detail="Invalid or expired QR token")

    token_hash = _hash_token(qr_token)

    with connection.cursor() as cursor:
        # Atomic redemption: only one request can change used_at from NULL.
        # Organisation, expiry and revocation are checked in the same query.
        cursor.execute(
            """
            UPDATE location_qr_tokens
            SET used_at = CURRENT_TIMESTAMP
            WHERE organisation_id = %s
              AND token_hash = %s
              AND used_at IS NULL
              AND revoked_at IS NULL
              AND expires_at > CURRENT_TIMESTAMP
            RETURNING zone_id
            """,
            (organisation_id, token_hash),
        )
        token_row = cursor.fetchone()

        if token_row is None:
            raise HTTPException(
                status_code=400,
                detail="Invalid, expired, or already-used QR token",
            )

        redeemed_zone_id = token_row[0]

        # Resolve the zone's floor and building inside the same organisation.
        cursor.execute(
            """
            SELECT
                z.id,
                z.name,
                f.id,
                f.name,
                b.id,
                b.name
            FROM location_zones z
            JOIN location_floors f
              ON f.organisation_id = z.organisation_id
             AND f.id = z.floor_id
            JOIN organisation_buildings b
              ON b.organisation_id = f.organisation_id
             AND b.id = f.building_id
            WHERE z.organisation_id = %s
              AND z.id = %s
            """,
            (organisation_id, redeemed_zone_id),
        )
        location_row = cursor.fetchone()

        if location_row is None:
            # Raising an exception also rolls back the token update when the
            # caller uses the normal connection transaction context.
            raise HTTPException(status_code=404, detail="QR location no longer exists")

        zone_id, zone_name, floor_id, floor_name, building_id, building_name = (
            location_row
        )

        # QR check-in records a scan of a valid code; it is not proof of identity
        # or guaranteed proof that the person is physically at that location.
        cursor.execute(
            """
            INSERT INTO location_observations (
                organisation_id,
                user_id,
                session_id,
                source,
                building_id,
                floor_id,
                zone_id,
                metadata
            )
            VALUES (
                %s, %s, %s, 'qr_check_in',
                %s, %s, %s,
                jsonb_build_object('verification', 'one_time_qr_token')
            )
            """,
            (
                organisation_id,
                user_id,
                session_id,
                building_id,
                floor_id,
                zone_id,
            ),
        )

    return {
        "success": True,
        "source": "qr_check_in",
        "building": {"id": str(building_id), "name": building_name},
        "floor": {"id": str(floor_id), "name": floor_name},
        "zone": {"id": str(zone_id), "name": zone_name},
        "message": "Location check-in recorded successfully",
    }

from datetime import datetime
from typing import Any
from uuid import UUID

from location.distance import calculate_distance_km


UNUSUAL_LOCATION_DISTANCE_KM = 500.0
MINIMUM_MULTIPLE_LOCATION_DISTANCE_KM = 100.0
MAXIMUM_TRAVEL_TIME_SECONDS = 4 * 60 * 60
MINIMUM_SUSPICIOUS_SPEED_KMH = 900.0


def assess_location(
    previous_latitude: float | None,
    previous_longitude: float | None,
    previous_observed_at: datetime | None,
    current_location: dict[str, Any] | None,
    current_time: datetime,
) -> dict[str, Any]:
    """Assess geographic change without treating it as proof of identity."""

    result: dict[str, Any] = {
        "unusual_location": False,
        "multiple_locations": False,
        "location_change_km": 0.0,
    }

    if (
        previous_latitude is None
        or previous_longitude is None
        or previous_observed_at is None
        or current_location is None
    ):
        return result

    try:
        distance = calculate_distance_km(
            float(previous_latitude),
            float(previous_longitude),
            float(current_location["latitude"]),
            float(current_location["longitude"]),
        )
    except (KeyError, TypeError, ValueError):
        return result

    elapsed_seconds = (
        current_time - previous_observed_at
    ).total_seconds()

    if elapsed_seconds <= 0:
        return result

    result["location_change_km"] = distance

    result["unusual_location"] = (
        distance >= UNUSUAL_LOCATION_DISTANCE_KM
    )

    if (
        distance >= MINIMUM_MULTIPLE_LOCATION_DISTANCE_KM
        and elapsed_seconds <= MAXIMUM_TRAVEL_TIME_SECONDS
    ):
        speed_kmh = distance / (elapsed_seconds / 3600)

        result["multiple_locations"] = (
            speed_kmh >= MINIMUM_SUSPICIOUS_SPEED_KMH
        )

    return result


def store_location_observation(
    connection: Any,
    organisation_id: UUID,
    session_id: UUID,
    user_id: UUID,
    location: dict[str, Any] | None,
) -> None:
    """Store latest session location and append an approximate IP observation."""

    if location is None:
        return

    with connection.cursor() as cursor:
        cursor.execute(
            """
            UPDATE sessions
            SET last_location_lat = %s,
                last_location_lon = %s,
                last_location_country = %s,
                last_location_at = CURRENT_TIMESTAMP
            WHERE organisation_id = %s
              AND id = %s
              AND status = 'active'
            """,
            (
                location["latitude"],
                location["longitude"],
                location.get("country"),
                organisation_id,
                session_id,
            ),
        )
        cursor.execute(
            """
            INSERT INTO location_observations (
                organisation_id, user_id, session_id, source,
                latitude, longitude, country, city, metadata
            )
            VALUES (%s, %s, %s, 'ip_geolocation', %s, %s, %s, %s,
                    jsonb_build_object('accuracy', 'approximate_ip_location'))
            """,
            (
                organisation_id,
                user_id,
                session_id,
                location["latitude"],
                location["longitude"],
                location.get("country"),
                location.get("city"),
            ),
        )

import math


EARTH_RADIUS_KM = 6371.0


def calculate_distance_km(
    latitude_one: float,
    longitude_one: float,
    latitude_two: float,
    longitude_two: float,
) -> float:
    """Calculate the great-circle distance between two coordinates."""

    values = (
        latitude_one,
        longitude_one,
        latitude_two,
        longitude_two,
    )

    if not all(math.isfinite(value) for value in values):
        raise ValueError("Coordinates must be finite numbers")

    if not -90 <= latitude_one <= 90:
        raise ValueError("Invalid first latitude")

    if not -90 <= latitude_two <= 90:
        raise ValueError("Invalid second latitude")

    if not -180 <= longitude_one <= 180:
        raise ValueError("Invalid first longitude")

    if not -180 <= longitude_two <= 180:
        raise ValueError("Invalid second longitude")

    lat_one = math.radians(latitude_one)
    lat_two = math.radians(latitude_two)

    lat_difference = math.radians(latitude_two - latitude_one)
    lon_difference = math.radians(longitude_two - longitude_one)

    value = (
        math.sin(lat_difference / 2) ** 2
        + math.cos(lat_one)
        * math.cos(lat_two)
        * math.sin(lon_difference / 2) ** 2
    )

    value = min(1.0, max(0.0, value))

    angle = 2 * math.atan2(
        math.sqrt(value),
        math.sqrt(1.0 - value),
    )

    return round(EARTH_RADIUS_KM * angle, 2)

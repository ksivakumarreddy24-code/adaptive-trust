import importlib
import ipaddress
import logging
import os
from functools import lru_cache
from typing import Any


logger = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def _get_reader() -> Any | None:
    """Open the configured local GeoIP database once."""

    database_path = os.getenv("GEOIP_DATABASE_PATH")

    if not database_path:
        return None

    if not os.path.isfile(database_path):
        logger.warning("Configured GeoIP database is unavailable")
        return None

    try:
        database_module = importlib.import_module("geoip2.database")
        reader_class = database_module.Reader
        return reader_class(database_path)
    except (ImportError, OSError, ValueError):
        logger.warning("Could not initialize local GeoIP database")
        return None


def lookup_ip_location(client_ip: str | None) -> dict[str, Any] | None:
    """
    Look up approximate location using a local GeoIP database.

    Private, reserved and invalid IP addresses are ignored.
    """

    if not client_ip:
        return None

    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        return None

    if not address.is_global:
        return None

    reader = _get_reader()

    if reader is None:
        return None

    try:
        response = reader.city(str(address))

        latitude = response.location.latitude
        longitude = response.location.longitude      
        country = response.country.name
        city = response.city.name
        if latitude is None or longitude is None:
            return None

        latitude = float(latitude)
        longitude = float(longitude)

        if not -90 <= latitude <= 90:
            return None

        if not -180 <= longitude <= 180:
            return None

        return {
            "latitude": latitude,
            "longitude": longitude,
            "country": country,
            "city": city,
        }

    except Exception as error:
        # A missing GeoIP record must never interrupt authentication.
        logger.debug(
            "GeoIP lookup unavailable (%s)",
            type(error).__name__,
        )
        return None

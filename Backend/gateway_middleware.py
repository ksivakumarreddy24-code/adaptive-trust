
import logging

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from database import get_connection, hash_token
from gateway import evaluate_access_request
from location.geoip import lookup_ip_location
from location.service import store_location_observation
from request_context import get_request_context
from risk_signals import collect_risk_signals


logger = logging.getLogger(__name__)


# This middleware checks every protected request before it reaches hospital records.
class AdaptiveTrustMiddleware(BaseHTTPMiddleware):

    async def dispatch(self, request: Request, call_next):

        # Protect only hospital application routes.
        if not request.url.path.startswith("/protected/"):
            return await call_next(request)

        authorization = request.headers.get("Authorization", "")

        if not authorization.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content={"detail": "Session token required"},
            )

        token = authorization[7:].strip()

        if not token:
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid session token"},
            )

        try:
            token_hash = hash_token(token)
            request_context = get_request_context(request)

            current_location = lookup_ip_location(
                request_context["client_ip"]
            )

            with get_connection() as connection:

                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT s.organisation_id, s.id, s.device_verified_at
                        FROM sessions s
                        JOIN organisations o
                          ON o.id = s.organisation_id AND o.is_active = TRUE
                        WHERE s.token_hash = %s
                          AND s.status = 'active'
                          AND s.expires_at > CURRENT_TIMESTAMP
                        """,
                        (token_hash,),
                    )

                    session = cursor.fetchone()

                if session is None:
                    return JSONResponse(
                        status_code=401,
                        content={
                            "detail": "Invalid or revoked session"
                        },
                    )

                organisation_id, session_id, device_verified_at = session

                if device_verified_at is None:
                    return JSONResponse(
                        status_code=401,
                        content={
                            "detail": "Device proof required. Verify this browser before accessing protected records."
                        },
                    )

                signals = collect_risk_signals(
                    connection=connection,
                    organisation_id=organisation_id,
                    session_id=session_id,
                    client_ip=request_context["client_ip"],
                    user_agent=request_context["user_agent"],
                    sensitive_page_access=True,
                    current_location=current_location,
                )

                result = evaluate_access_request(
                    connection=connection,
                    organisation_id=organisation_id,
                    session_id=session_id,
                    signals=signals,
                    event_type="protected_route_access",
                )

                if result["allowed"]:
                    with connection.cursor() as cursor:
                        cursor.execute(
                            """
                            UPDATE sessions
                            SET last_ip = %s::inet,
                                last_user_agent = %s
                            WHERE organisation_id = %s
                              AND id = %s
                              AND status = 'active'
                            """,
                            (
                                request_context["client_ip"],
                                request_context["user_agent"],
                                organisation_id,
                                session_id,
                            ),
                        )

                        cursor.execute(
                            """
                            UPDATE devices
                            SET last_seen = CURRENT_TIMESTAMP
                            WHERE organisation_id = %s
                              AND id = %s
                              AND status = 'active'
                            """,
                            (
                                organisation_id,
                                result["device_id"],
                            ),
                        )

                    store_location_observation(
                        connection=connection,
                        organisation_id=organisation_id,
                        session_id=session_id,
                        user_id=result["user_id"],
                        location=current_location,
                    )

        except Exception:
            logger.exception("AdaptiveTrust middleware error")

            return JSONResponse(
                status_code=503,
                content={
                    "detail": "Security gateway unavailable"
                },
            )

        if not result["allowed"]:
            reason = result.get("reason")

            status_code = (
                401
                if reason in {
                    "Session expired",
                    "Session idle timeout",
                    "Session is not active",
                }
                else 403
            )

            return JSONResponse(
                status_code=status_code,
                content={
                    "detail": "AdaptiveTrust blocked this request",
                    "decision": result["decision"],
                    "risk_score": result["risk_score"],
                    "reason": reason,
                },
            )

        request.state.organisation_id = organisation_id
        request.state.session_id = session_id
        request.state.user_id = result.get("user_id")

        return await call_next(request)

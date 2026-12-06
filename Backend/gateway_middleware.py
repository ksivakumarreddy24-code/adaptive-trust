
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from database import get_connection, hash_token
from gateway import evaluate_access_request

class AdaptiveTrustMiddleware(BaseHTTPMiddleware):

    async def dispatch(self, request: Request, call_next):

        # Protect only routes under /protected/.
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

            with get_connection() as connection:

                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT organisation_id, id
                        FROM sessions
                        WHERE token_hash = %s
                          AND status = 'active'
                          AND expires_at > CURRENT_TIMESTAMP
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

                organisation_id, session_id = session

                # Determine sensitive access using the server-side route.
                signals = {
                    "sensitive_page_access": (
                        request.url.path.startswith("/protected/")
                    )
                }

                result = evaluate_access_request(
                    connection=connection,
                    organisation_id=organisation_id,
                    session_id=session_id,
                    signals=signals,
                    event_type="protected_route_access",
                )

                # Update device activity only after successful evaluation.
                if result["allowed"]:
                    with connection.cursor() as cursor:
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

        except Exception:
            return JSONResponse(
                status_code=503,
                content={
                    "detail": "Security gateway unavailable"
                },
            )

        if not result["allowed"]:
            status_code = (
                401
                if result.get("reason") == "Session expired"
                else 403
            )

            return JSONResponse(
                status_code=status_code,
                content={
                    "detail": "AdaptiveTrust blocked this request",
                    "decision": result["decision"],
                    "risk_score": result["risk_score"],
                    "reason": result.get("reason"),
                },
            )

        request.state.organisation_id = organisation_id
        request.state.session_id = session_id
        request.state.user_id = result.get("user_id")

        return await call_next(request)
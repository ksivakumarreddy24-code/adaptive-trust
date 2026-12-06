
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from database import get_connection, hash_token
from gateway import evaluate_access_request

class AdaptiveTrustMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Only protect routes under /protected/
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
                        """,
                        (token_hash,),
                    )
                    session = cursor.fetchone()

                if session is None:
                    return JSONResponse(
                        status_code=401,
                        content={"detail": "Invalid or revoked session"},
                    )

                organisation_id, session_id = session

                # Signals are deliberately not accepted from the browser.
                # Trusted server-side signals can be added here later.
                result = evaluate_access_request(
                    connection=connection,
                    organisation_id=organisation_id,
                    session_id=session_id,
                    signals={},
                    event_type="protected_route_access",
                )

            if not result["allowed"]:
                return JSONResponse(
                    status_code=403,
                    content={
                        "detail": "AdaptiveTrust blocked this request",
                        "decision": result["decision"],
                        "risk_score": result["risk_score"],
                    },
                )

            request.state.organisation_id = organisation_id
            request.state.session_id = session_id
            request.state.user_id = result.get("user_id")

            return await call_next(request)

        except Exception:
            return JSONResponse(
                status_code=503,
                content={"detail": "Security gateway unavailable"},
            )
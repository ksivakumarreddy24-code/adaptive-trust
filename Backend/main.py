
from uuid import UUID
from typing import Any
from fastapi import FastAPI, HTTPException, Header, Request
from pydantic import BaseModel
from pydantic import BaseModel, Field, StrictBool
from monitoring.service import (get_security_event_analytics,get_filtered_security_events,)
from monitoring.alerts import get_security_alerts
from mfa.schemas import (MFAEnableRequest,MFAVerifyRequest,)
from mfa.service import (is_mfa_enabled,setup_mfa,enable_mfa,create_login_challenge,verify_login_challenge,)
from rate_limiter import (check_login_rate_limit,clear_login_rate_limit,)
from security_headers import SecurityHeadersMiddleware
from rate_limiter import (check_login_rate_limit,clear_login_rate_limit,record_failed_login_attempt,)

import psycopg
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware

from database import (
    get_connection,
    check_database,
    register_device,
    create_session,
    create_challenge,
    verify_device_challenge,
    hash_token,
)

from schemas import (
    DeviceRegistration,
    ChallengeVerification,
    LoginRequest,
)

from auth import authenticate_user

from sessions import (
    get_user_sessions,
    revoke_session,
)

from devices import (
    get_organisation_devices,
    approve_device,
    revoke_device,
)

from gateway import evaluate_access_request

from dashboard import (
    get_dashboard_summary,
    get_dashboard_events,
)

from demo import run_demo_scenario

from gateway_middleware import AdaptiveTrustMiddleware


class GatewayEvaluationRequest(BaseModel):
    organisation_id: UUID
    session_id: UUID
    signals: dict[str, StrictBool] = Field(default_factory=dict)


app = FastAPI(
    title="AdaptiveTrust API",
    description="Continuous Session Security Platform",
    version="1.0.0",
)


# ---------------------------------
# MIDDLEWARE CONFIGURATION
# ---------------------------------

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AdaptiveTrustMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------
# AUTHENTICATION HELPERS
# ---------------------------------

def get_bearer_token(authorization: str | None) -> str:

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Session token required",
        )

    token = authorization[7:].strip()

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Invalid session token",
        )

    return token


def get_current_user(authorization: str | None) -> dict:

    token = get_bearer_token(authorization)
    token_hash = hash_token(token)

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    s.organisation_id,
                    s.user_id,
                    s.id,
                    u.role
                FROM sessions s
                JOIN users u
                  ON u.id = s.user_id
                 AND u.organisation_id = s.organisation_id
                JOIN devices d
                  ON d.id = s.device_id
                 AND d.organisation_id = s.organisation_id
                WHERE s.token_hash = %s
                  AND s.status = 'active'
                  AND s.expires_at > CURRENT_TIMESTAMP
                  AND u.is_active = TRUE
                  AND d.status = 'active'
                """,
                (token_hash,),
            )

            result = cursor.fetchone()

    if result is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session",
        )

    return {
        "organisation_id": result[0],
        "user_id": result[1],
        "session_id": result[2],
        "role": result[3],
    }


def require_admin(
    authorization: str | None,
    organisation_id: UUID,
) -> dict:

    user = get_current_user(authorization)

    if user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator access required",
        )

    if user["organisation_id"] != organisation_id:
        raise HTTPException(
            status_code=403,
            detail="Organisation access denied",
        )

    return user


# ---------------------------------
# BASIC ENDPOINTS
# ---------------------------------

@app.get("/")
def home():

    return {
        "message": "Welcome to AdaptiveTrust"
    }


@app.get("/health")
def health():

    return {
        "status": "healthy",
        "application": "AdaptiveTrust",
    }


@app.get("/db-health")
def database_health():

    if check_database():
        return {
            "status": "connected",
            "database": "adaptivetrust",
        }

    raise HTTPException(
        status_code=503,
        detail="Database connection failed",
    )


# ---------------------------------
# AUTHENTICATION
# ---------------------------------

@app.post("/auth/login")
def login(data: LoginRequest, request: Request):

    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    user = None
    retry_after = 0
    mfa_required = False
    mfa_challenge = None

    with get_connection() as connection:

        retry_after = check_login_rate_limit(
            connection,
            data.organisation_id,
            data.email,
            client_ip,
        )

        if retry_after == 0:

            user = authenticate_user(
                connection,
                data.organisation_id,
                data.email,
                data.password,
            )

            if user is None:
                retry_after = record_failed_login_attempt(
                    connection,
                    data.organisation_id,
                    data.email,
                    client_ip,
                )

            else:
                clear_login_rate_limit(
                    connection,
                    data.organisation_id,
                    data.email,
                    client_ip,
                )

                mfa_required = is_mfa_enabled(
                    connection,
                    user["organisation_id"],
                    user["user_id"],
                )

                if mfa_required:
                    mfa_challenge = create_login_challenge(
                        connection,
                        user["organisation_id"],
                        user["user_id"],
                        data.device_id,
                    )

    if retry_after > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
        )

    if mfa_required:
        if mfa_challenge is None:
            raise HTTPException(
                status_code=403,
                detail="MFA challenge could not be created",
            )

        return {
            "message": "Password verified. MFA required.",
            "user": {
                "user_id": str(user["user_id"]),
                "name": user["full_name"],
                "email": user["email"],
                "role": user["role"],
            },
            **mfa_challenge,
        }

    result = create_session(
        user["organisation_id"],
        user["user_id"],
        data.device_id,
    )

    if result is None:
        raise HTTPException(
            status_code=403,
            detail="Device is not active or user is not authorised",
        )

    return {
        "message": "Login successful",
        "user": {
            "user_id": str(user["user_id"]),
            "name": user["full_name"],
            "email": user["email"],
            "role": user["role"],
        },
        **result,
    }

@app.post("/auth/mfa/setup")
def mfa_setup(
    authorization: str | None = Header(default=None),
):
    user = get_current_user(authorization)

    with get_connection() as connection:
        result = setup_mfa(
            connection,
            user["organisation_id"],
            user["user_id"],
            "",
        )

    if result is None:
        raise HTTPException(
            status_code=409,
            detail="MFA is already enabled",
        )

    return {
        "message": "Scan the authenticator setup URI and verify a code to enable MFA",
        **result,
    }


@app.post("/auth/mfa/enable")
def mfa_enable(
    data: MFAEnableRequest,
    authorization: str | None = Header(default=None),
):
    user = get_current_user(authorization)

    with get_connection() as connection:
        success = enable_mfa(
            connection,
            user["organisation_id"],
            user["user_id"],
            data.code,
        )

    if not success:
        raise HTTPException(
            status_code=400,
            detail="Invalid code or MFA enrollment unavailable",
        )

    return {
        "message": "MFA enabled successfully",
    }


@app.post("/auth/mfa/verify")
def mfa_verify(data: MFAVerifyRequest):

    result = verify_login_challenge(
        data.challenge_id,
        data.challenge_token,
        data.code,
    )

    if result is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid, expired or already-used MFA challenge",
        )

    return result


# ---------------------------------
# DEVICE REGISTRATION
# ---------------------------------

@app.post("/devices/register", status_code=201)
def device_registration(device: DeviceRegistration):

    try:
        result = register_device(
            device.organisation_id,
            device.user_id,
            device.device_name,
            device.device_type,
            device.public_key,
        )

        if result is None:
            raise HTTPException(
                status_code=404,
                detail="Active user not found",
            )

        device_id, status, registered_at = result

        return {
            "message": "Device registration submitted",
            "device_id": str(device_id),
            "status": status,
            "registered_at": registered_at,
        }

    except HTTPException:
        raise

    except psycopg.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Device registration failed",
        ) from error


# ---------------------------------
# DEVICE MANAGEMENT
# ---------------------------------

@app.get("/organisations/{organisation_id}/devices")
def list_devices(
    organisation_id: UUID,
    authorization: str | None = Header(default=None),
):

    require_admin(
        authorization,
        organisation_id,
    )

    with get_connection() as connection:
        return get_organisation_devices(
            connection,
            organisation_id,
        )


@app.post(
    "/organisations/{organisation_id}/devices/{device_id}/approve"
)
def approve_registered_device(
    organisation_id: UUID,
    device_id: UUID,
    authorization: str | None = Header(default=None),
):

    require_admin(
        authorization,
        organisation_id,
    )

    with get_connection() as connection:
        approved = approve_device(
            connection,
            organisation_id,
            device_id,
        )

    if not approved:
        raise HTTPException(
            status_code=404,
            detail="Pending device not found",
        )

    return {
        "message": "Device approved",
        "device_id": str(device_id),
    }


@app.post(
    "/organisations/{organisation_id}/devices/{device_id}/revoke"
)
def revoke_registered_device(
    organisation_id: UUID,
    device_id: UUID,
    authorization: str | None = Header(default=None),
):

    require_admin(
        authorization,
        organisation_id,
    )

    with get_connection() as connection:
        revoked_sessions = revoke_device(
            connection,
            organisation_id,
            device_id,
        )

    if revoked_sessions is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found or already revoked",
        )

    return {
        "message": "Device revoked successfully",
        "device_id": str(device_id),
        "sessions_revoked": revoked_sessions,
    }


# ---------------------------------
# SESSION MANAGEMENT
# ---------------------------------

@app.get("/sessions/me")
def my_sessions(
    authorization: str | None = Header(default=None),
):

    user = get_current_user(authorization)

    with get_connection() as connection:
        return get_user_sessions(
            connection,
            user["organisation_id"],
            user["user_id"],
        )


@app.post("/sessions/{session_id}/revoke")
def revoke_user_session(
    session_id: UUID,
    authorization: str | None = Header(default=None),
):

    user = get_current_user(authorization)

    with get_connection() as connection:
        revoked = revoke_session(
            connection,
            user["organisation_id"],
            session_id,
            user_id=user["user_id"],
        )

    if not revoked:
        raise HTTPException(
            status_code=404,
            detail="Active session not found",
        )

    return {
        "message": "Session revoked",
        "session_id": str(session_id),
    }


# ---------------------------------
# DEVICE CHALLENGE VERIFICATION
# ---------------------------------

@app.post("/sessions/{session_id}/challenge")
def generate_challenge(
    session_id: UUID,
    authorization: str | None = Header(default=None),
):

    token = get_bearer_token(authorization)
    user = get_current_user(authorization)

    if user["session_id"] != session_id:
        raise HTTPException(
            status_code=403,
            detail="Session access denied",
        )

    result = create_challenge(
        str(session_id),
        token,
    )

    if result is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session",
        )

    return {
        "message": "Challenge generated",
        **result,
    }


@app.post("/sessions/{session_id}/verify")
def verify_challenge(
    session_id: UUID,
    data: ChallengeVerification,
    authorization: str | None = Header(default=None),
):

    token = get_bearer_token(authorization)
    user = get_current_user(authorization)

    if user["session_id"] != session_id:
        raise HTTPException(
            status_code=403,
            detail="Session access denied",
        )

    verified = verify_device_challenge(
        str(session_id),
        token,
        data.nonce,
        data.signature,
    )

    if not verified:
        raise HTTPException(
            status_code=401,
            detail="Invalid, expired, or already-used challenge",
        )

    return {
        "message": "Device challenge verified",
        "verified": True,
    }


# ---------------------------------
# GATEWAY
# ---------------------------------

@app.post("/gateway/evaluate")
def gateway_evaluate(
    request: GatewayEvaluationRequest,
    authorization: str | None = Header(default=None),
):

    user = get_current_user(authorization)

    if request.organisation_id != user["organisation_id"]:
        raise HTTPException(
            status_code=403,
            detail="Organisation access denied",
        )

    if request.session_id != user["session_id"]:
        raise HTTPException(
            status_code=403,
            detail="Session access denied",
        )

    with get_connection() as connection:
        return evaluate_access_request(
            connection=connection,
            organisation_id=user["organisation_id"],
            session_id=user["session_id"],
            signals=request.signals,
        )


# ---------------------------------
# DASHBOARD
# ---------------------------------

@app.get("/dashboard/{organisation_id}/summary")
def dashboard_summary(
    organisation_id: UUID,
    authorization: str | None = Header(default=None),
):

    require_admin(
        authorization,
        organisation_id,
    )

    with get_connection() as connection:
        return get_dashboard_summary(
            connection,
            organisation_id,
        )


@app.get("/dashboard/{organisation_id}/events")
def dashboard_events(
    organisation_id: UUID,
    limit: int = 20,
    authorization: str | None = Header(default=None),
):

    require_admin(
        authorization,
        organisation_id,
    )

    with get_connection() as connection:
        return get_dashboard_events(
            connection,
            organisation_id,
            limit,
        )


# ---------------------------------
# DEMONSTRATION
# ---------------------------------

@app.post("/demo/{scenario}")
def demo_scenario(
    scenario: str,
    session_id: UUID,
    authorization: str | None = Header(default=None),
):

    user = get_current_user(authorization)

    if user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator access required",
        )

    try:
        with get_connection() as connection:
            return run_demo_scenario(
                connection,
                user["organisation_id"],
                session_id,
                scenario,
            )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error


# ---------------------------------
# PROTECTED HOSPITAL APPLICATION
# ---------------------------------

@app.get("/protected/hospital-records")
def hospital_records():

    return {
        "message": "Access granted by AdaptiveTrust",
        "application": "Demo Hospital Records",
        "records": [
            {
                "record_id": "PATIENT-001",
                "description": "Demo patient record",
            },
            {
                "record_id": "PATIENT-002",
                "description": "Demo patient record",
            },
        ],
    }

# ---------------------------------
# SECURITY MONITORING
# ---------------------------------


@app.get("/monitoring/{organisation_id}/events")
def monitoring_events(
    organisation_id: UUID,
    decision: str | None = None,
    event_type: str | None = None,
    since_hours: int = 24,
    limit: int = 50,
    offset: int = 0,
    authorization: str | None = Header(default=None),
):
    require_admin(
        authorization,
        organisation_id,
    )

    try:
        with get_connection() as connection:
            return get_filtered_security_events(
                connection=connection,
                organisation_id=organisation_id,
                decision=decision,
                event_type=event_type,
                since_hours=since_hours,
                limit=limit,
                offset=offset,
            )

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        ) from error


@app.get("/monitoring/{organisation_id}/analytics")
def monitoring_analytics(
    organisation_id: UUID,
    since_hours: int = 24,
    authorization: str | None = Header(default=None),
):
    require_admin(
        authorization,
        organisation_id,
    )

    try:
        with get_connection() as connection:
            return get_security_event_analytics(
                connection=connection,
                organisation_id=organisation_id,
                since_hours=since_hours,
            )

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        ) from error


@app.get("/monitoring/{organisation_id}/alerts")
def monitoring_alerts(
    organisation_id: UUID,
    since_minutes: int = 60,
    authorization: str | None = Header(default=None),
):
    require_admin(
        authorization,
        organisation_id,
    )

    try:
        with get_connection() as connection:
            return get_security_alerts(
                connection=connection,
                organisation_id=organisation_id,
                since_minutes=since_minutes,
            )

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        ) from error
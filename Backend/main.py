from uuid import UUID
from typing import Any
import secrets
import logging
from schemas import BrowserEnrollmentOtpRequest
from email_otp import (make_otp_hash,send_enrollment_otp,verify_otp_hash,)
from schemas import (DeviceRegistration,BrowserDeviceEnrollment,ChallengeVerification,LoginRequest,)
from mfa.crypto import decrypt_secret
from mfa.otp import verify_totp
from fastapi import FastAPI, HTTPException, Header, Request
from policies import (get_organisation_policy,update_organisation_policy,)
from pydantic import BaseModel, Field, StrictBool, field_validator
from typing import Literal
from monitoring.service import (get_security_event_analytics,get_filtered_security_events,)
from monitoring.alerts import get_security_alerts
from mfa.schemas import (MFAEnableRequest,MFAVerifyRequest,)
from mfa.service import (is_mfa_enabled,setup_mfa,enable_mfa,create_login_challenge,verify_login_challenge,)
from rate_limiter import (check_login_rate_limit,clear_login_rate_limit,)
from security_headers import SecurityHeadersMiddleware
from rbac import (
    NURSING_RECORD_TYPES,
    create_role,
    get_organisation_profile,
    get_permission_catalogue,
    get_registration_roles,
    get_user_permissions,
    is_self_registerable_role,
    list_roles,
    set_role_permissions,
    set_user_roles,
    update_organisation_branding,
)
from rate_limiter import (check_login_rate_limit,clear_login_rate_limit,record_failed_login_attempt,)

logger = logging.getLogger(__name__)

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

from auth import authenticate_user, password_hasher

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

from security_events import record_pre_auth_event, record_security_event

from demo import run_demo_scenario

from gateway_middleware import AdaptiveTrustMiddleware
from location.qr import create_qr_token, redeem_qr_token #pyright: ignore


class GatewayEvaluationRequest(BaseModel):
    organisation_id: UUID
    session_id: UUID
    signals: dict[str, StrictBool] = Field(default_factory=dict)


class BuildingCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    address: str | None = Field(default=None, max_length=500)
    city: str | None = Field(default=None, max_length=100)
    country: str | None = Field(default=None, max_length=100)
    latitude: float | None = Field(default=None, ge=-90, le=90)
    longitude: float | None = Field(default=None, ge=-180, le=180)


class FloorCreate(BaseModel):
    building_id: UUID
    name: str = Field(min_length=1, max_length=100)
    floor_number: int = Field(ge=-5, le=200)


class ZoneCreate(BaseModel):
    floor_id: UUID
    name: str = Field(min_length=1, max_length=120)
    zone_type: str = Field(default="general", min_length=1, max_length=50)


class QRTokenCreate(BaseModel):
    zone_id: UUID
    lifetime_minutes: int = Field(default=5, ge=1, le=15)


class QRCheckInRequest(BaseModel):
    qr_token: str = Field(min_length=20, max_length=200)

class SecurityPolicyUpdate(BaseModel):
    require_mfa: bool
    require_device_approval: bool

    idle_timeout_minutes: int = Field(ge=5, le=1440)
    absolute_session_hours: int = Field(ge=1, le=168)

    monitor_threshold: int = Field(ge=1, le=99)
    challenge_threshold: int = Field(ge=2, le=100)
    restrict_threshold: int = Field(ge=3, le=100)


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


def get_current_user(
    authorization: str | None,
    require_device_proof: bool = True,
) -> dict:
    """Load an active session and, by default, require device-key proof."""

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
                    u.role,
                    s.device_verified_at
                FROM sessions s
                JOIN organisations o ON o.id = s.organisation_id AND o.is_active = TRUE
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

    if require_device_proof and result[4] is None:
        raise HTTPException(
            status_code=401,
            detail="Device proof required. Verify this browser before continuing.",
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


def require_permission(
    authorization: str | None,
    organisation_id: UUID | None,
    permission: str,
) -> dict:
    """Authenticate the session and require one named permission.

    The organisation always comes from the authenticated session.
    When a route also carries an organisation id in its URL, that id must
    match the session organisation or the request is refused. Passing
    organisation_id=None means the route has no URL organisation.
    """

    user = get_current_user(authorization)

    if organisation_id is not None and user["organisation_id"] != organisation_id:
        raise HTTPException(
            status_code=403,
            detail="Organisation access denied",
        )

    with get_connection() as connection:
        permissions = get_user_permissions(
            connection,
            user["organisation_id"],
            user["user_id"],
        )

    if permission not in permissions:
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to perform this action",
        )

    user["permissions"] = permissions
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
    user_agent = request.headers.get("user-agent", "")

    user = None
    retry_after = 0
    mfa_required = False
    mfa_challenge = None
    mfa_enrollment_missing = False
    organisation_policy = None
    user: dict | None = None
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
                try:
                    record_pre_auth_event(
                        connection,
                        event_type="login_failed",
                        decision="deny",
                        risk_score=15,
                        organisation_id=data.organisation_id,
                        ip=client_ip,
                        user_agent=user_agent,
                        details={"reason": "invalid_credentials"},
                    )
                except Exception:  # pragma: no cover - logging must never break auth
                    pass

            else:
                clear_login_rate_limit(
                    connection,
                    data.organisation_id,
                    data.email,
                    client_ip,
                )

                organisation_policy = get_organisation_policy(
                    connection,
                    user["organisation_id"],
                )

                if organisation_policy is None:
                    try:
                        record_security_event(
                            connection,
                            organisation_id=user["organisation_id"],
                            event_type="login_failed",
                            risk_score=20,
                            decision="deny",
                            user_id=user["user_id"],
                            details={"reason": "policy_load_failed"},
                        )
                    except Exception:  # pragma: no cover
                        pass
                    raise HTTPException(
                        status_code=403,
                        detail="Organisation policy could not be loaded",
                    )

                mfa_enabled = is_mfa_enabled(
                    connection,
                    user["organisation_id"],
                    user["user_id"],
                )

                mfa_enrollment_missing = (
                    organisation_policy["require_mfa"] and not mfa_enabled
                )

                mfa_required = (
                    organisation_policy["require_mfa"] or mfa_enabled
                )

                if mfa_required and not mfa_enrollment_missing:
                    mfa_challenge = create_login_challenge(
                        connection,
                        user["organisation_id"],
                        user["user_id"],
                        data.device_id,
                        require_device_approval=organisation_policy[
                            "require_device_approval"
                        ],
                    )

                try:
                    record_security_event(
                        connection,
                        organisation_id=user["organisation_id"],
                        event_type="login_password_verified",
                        risk_score=0,
                        decision="allow",
                        user_id=user["user_id"],
                        details={"mfa_required": mfa_required},
                    )
                except Exception:  # pragma: no cover
                    pass

    if retry_after > 0:
        try:
            with get_connection() as conn:
                record_pre_auth_event(
                    conn,
                    event_type="login_rate_limited",
                    decision="deny",
                    risk_score=25,
                    organisation_id=data.organisation_id,
                    ip=client_ip,
                    user_agent=user_agent,
                    details={"reason": "rate_limit"},
                )
        except Exception:  # pragma: no cover
            pass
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

    if mfa_enrollment_missing:
        raise HTTPException(
            status_code=403,
            detail=(
                "Your organisation requires MFA. "
                "Contact your administrator to complete MFA enrollment."
            ),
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

    if organisation_policy is None:
        raise HTTPException(
            status_code=403,
            detail="Organisation policy could not be loaded",
        )

    result = create_session(
        user["organisation_id"],
        user["user_id"],
        data.device_id,
        absolute_session_hours=organisation_policy["absolute_session_hours"],
        require_device_approval=organisation_policy["require_device_approval"],
    )

    if result is None:
        try:
            with get_connection() as conn:
                record_security_event(
                    conn,
                    organisation_id=user["organisation_id"],
                    event_type="login_blocked_device",
                    risk_score=30,
                    decision="deny",
                    user_id=user["user_id"],
                    details={"reason": "device_not_active"},
                )
        except Exception:  # pragma: no cover
            pass
        raise HTTPException(
            status_code=403,
            detail="Device is not active or user is not authorised",
        )

    try:
        with get_connection() as conn:
            record_security_event(
                conn,
                organisation_id=user["organisation_id"],
                event_type="login_success",
                risk_score=0,
                decision="allow",
                user_id=user["user_id"],
            )
    except Exception:  # pragma: no cover
        pass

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


@app.post("/auth/devices/email-otp/request")
def request_browser_enrollment_otp(
    data: BrowserEnrollmentOtpRequest,
    request: Request,
):
    client_ip = request.client.host if request.client else "unknown"
    auth_error = None
    retry_after = 0
    user = None

    with get_connection() as connection:
        retry_after = check_login_rate_limit(
            connection,
            data.organisation_id,
            data.email,
            client_ip,
        )

        if retry_after > 0:
            auth_error = (429, "Too many attempts. Try again later.")

        else:
            user = authenticate_user(
                connection,
                data.organisation_id,
                data.email,
                data.password,
            )

            if user is None:
                record_failed_login_attempt(
                    connection,
                    data.organisation_id,
                    data.email,
                    client_ip,
                )
                auth_error = (401, "Invalid email or password.")

            else:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT id
                        FROM users
                        WHERE organisation_id = %s
                          AND id = %s
                          AND is_active = TRUE
                        FOR UPDATE
                        """,
                        (
                            user["organisation_id"],
                            user["user_id"],
                        ),
                    )

                    active_user = cursor.fetchone()

                    if active_user is None:
                        auth_error = (403, "User account is not active.")

                    else:
                        cursor.execute(
                            """
                            SELECT
                                COUNT(*) FILTER (
                                    WHERE created_at >
                                    CURRENT_TIMESTAMP - INTERVAL '1 hour'
                                )::INTEGER,
                                GREATEST(
                                    0,
                                    CEIL(
                                        EXTRACT(
                                            EPOCH FROM (
                                                MAX(created_at)
                                                + INTERVAL '60 seconds'
                                                - CURRENT_TIMESTAMP
                                            )
                                        )
                                    )::INTEGER
                                )
                            FROM device_enrollment_email_otps
                            WHERE organisation_id = %s
                              AND user_id = %s
                            """,
                            (
                                user["organisation_id"],
                                user["user_id"],
                            ),
                        )

                        request_count, cooldown = cursor.fetchone()

                        if request_count >= 5:
                            retry_after = 3600
                            auth_error = (
                                429,
                                "Too many email codes requested. Try again later.",
                            )

                        elif cooldown > 0:
                            retry_after = cooldown
                            auth_error = (
                                429,
                                "Please wait before requesting another email code.",
                            )

                        else:
                            code = f"{secrets.randbelow(1_000_000):06d}"

                            code_hash = make_otp_hash(
                                str(user["organisation_id"]),
                                str(user["user_id"]),
                                code,
                            )

                            cursor.execute(
                                """
                                UPDATE device_enrollment_email_otps
                                SET consumed_at = CURRENT_TIMESTAMP
                                WHERE organisation_id = %s
                                  AND user_id = %s
                                  AND consumed_at IS NULL
                                """,
                                (
                                    user["organisation_id"],
                                    user["user_id"],
                                ),
                            )

                            cursor.execute(
                                """
                                INSERT INTO device_enrollment_email_otps (
                                    organisation_id,
                                    user_id,
                                    code_hash,
                                    expires_at
                                )
                                VALUES (
                                    %s,
                                    %s,
                                    %s,
                                    CURRENT_TIMESTAMP + INTERVAL '10 minutes'
                                )
                                RETURNING id
                                """,
                                (
                                    user["organisation_id"],
                                    user["user_id"],
                                    code_hash,
                                ),
                            )

                            otp_id = cursor.fetchone()[0]

                            try:
                                send_enrollment_otp(
                                    user["email"],
                                    code,
                                )
                            except Exception as exc:
                                logger.exception(
                                    "Browser enrollment email delivery failed"
                                )

                                cursor.execute(
                                    """
                                    DELETE FROM device_enrollment_email_otps
                                    WHERE id = %s
                                    """,
                                    (otp_id,),
                                )

                                auth_error = (
                                    503,
                                    "Email delivery is temporarily unavailable. Please try again.",
                                )

                if auth_error is None:
                    clear_login_rate_limit(
                        connection,
                        data.organisation_id,
                        data.email,
                        client_ip,
                    )

    if auth_error is not None:
        status_code, detail = auth_error
        headers = (
            {"Retry-After": str(retry_after)}
            if status_code == 429
            else None
        )
        raise HTTPException(
            status_code=status_code,
            detail=detail,
            headers=headers,
        )

    return {
        "message": "Verification code sent. Check your email inbox and spam folder.",
        "expires_in_seconds": 600,
    }

# ---------------------------------
# DEVICE REGISTRATION
# ---------------------------------

@app.post("/auth/devices/register", status_code=201)
def enroll_browser_device(data: BrowserDeviceEnrollment, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    auth_error = None
    device = None
    user: dict | None = None
    otp_id = None
    with get_connection() as connection:
        retry_after = check_login_rate_limit(
            connection,
            data.organisation_id,
            data.email,
            client_ip,
        )

        if retry_after > 0:
            auth_error = (
                429,
                "Too many attempts. Try again later.",
            )
        else:
            user = authenticate_user(
                connection,
                data.organisation_id,
                data.email,
                data.password,
            )

            if user is None:
                record_failed_login_attempt(
                    connection,
                    data.organisation_id,
                    data.email,
                    client_ip,
                )
                auth_error = (401, "Invalid email or password")

            else:
                policy = get_organisation_policy(
                    connection,
                    user["organisation_id"],
                )

                mfa_enabled = is_mfa_enabled(
                    connection,
                    user["organisation_id"],
                    user["user_id"],
                )

                mfa_required = policy["require_mfa"] or mfa_enabled

                if policy["require_mfa"] and not mfa_enabled:
                    auth_error = (
                        403,
                        "Your organisation requires MFA enrollment before device registration.",
                    )

                else:
                    with connection.cursor() as cursor:
                        cursor.execute(
                            """
                            SELECT id
                            FROM users
                            WHERE organisation_id = %s
                              AND id = %s
                              AND is_active = TRUE
                            FOR UPDATE
                            """,
                            (user["organisation_id"], user["user_id"]),
                        )

                        if cursor.fetchone() is None:
                            auth_error = (
                                403,
                                "User account is not active",
                            )
                        else:
                            cursor.execute(
                                """
                                SELECT id, code_hash, attempts
                                FROM device_enrollment_email_otps
                                WHERE organisation_id = %s
                                  AND user_id = %s
                                  AND consumed_at IS NULL
                                  AND expires_at > CURRENT_TIMESTAMP
                                ORDER BY created_at DESC
                                LIMIT 1
                                FOR UPDATE
                                """,
                                (
                                    user["organisation_id"],
                                    user["user_id"],
                                ),
                            )
                            otp_row = cursor.fetchone()
                            if otp_row is None:
                                auth_error = (
                                    401,
                                    "Email verification code is invalid or expired. Request a new code.",
                                )
                            else:
                                stored_otp_id, stored_hash, attempts = otp_row
                                if attempts >= 5:
                                    auth_error = (
                                        429,
                                        "Too many incorrect email verification attempts. Request a new code.",
                                    )
                                elif not verify_otp_hash(
                                    str(user["organisation_id"]),
                                    str(user["user_id"]),
                                    data.email_otp,
                                    stored_hash,
                                ):
                                    cursor.execute(
                                        """
                                        UPDATE device_enrollment_email_otps
                                        SET attempts = attempts + 1
                                        WHERE id = %s
                                        """,
                                        (stored_otp_id,),
                                    )
                                    auth_error = (
                                        401,
                                        "Incorrect email verification code.",
                                    )
                                else:
                                    otp_id = stored_otp_id

                        if auth_error is None and mfa_required and not data.mfa_code:
                            auth_error = (
                                403,
                                "Enter your authenticator code to register this device.",
                            )

                        elif auth_error is None and mfa_required:
                            cursor.execute(
                                """
                                SELECT encrypted_secret, last_used_step
                                FROM user_mfa
                                WHERE organisation_id = %s
                                  AND user_id = %s
                                  AND enabled = TRUE
                                FOR UPDATE
                                """,
                                (
                                    user["organisation_id"],
                                    user["user_id"],
                                ),
                            )

                            mfa_row = cursor.fetchone()

                            if mfa_row is None:
                                auth_error = (
                                    403,
                                    "MFA is not enabled for this account.",
                                )
                            else:
                                encrypted_secret, last_used_step = mfa_row
                                secret = decrypt_secret(encrypted_secret)
                                matched_step = verify_totp(
                                    secret,
                                    data.mfa_code or "",
                                )

                                if (
                                    matched_step is None
                                    or (
                                        last_used_step is not None
                                        and matched_step <= last_used_step
                                    )
                                ):
                                    record_failed_login_attempt(
                                        connection,
                                        data.organisation_id,
                                        data.email,
                                        client_ip,
                                    )
                                    auth_error = (
                                        401,
                                        "Invalid or already-used authenticator code.",
                                    )
                                else:
                                    cursor.execute(
                                        """
                                        UPDATE user_mfa
                                        SET last_used_step = %s,
                                            updated_at = CURRENT_TIMESTAMP
                                        WHERE organisation_id = %s
                                          AND user_id = %s
                                          AND enabled = TRUE
                                        """,
                                        (
                                            matched_step,
                                            user["organisation_id"],
                                            user["user_id"],
                                        ),
                                    )

                        if auth_error is None and otp_id is not None:
                            cursor.execute(
                                """
                                UPDATE device_enrollment_email_otps
                                SET consumed_at = CURRENT_TIMESTAMP
                                WHERE id = %s
                                  AND consumed_at IS NULL
                                  AND expires_at > CURRENT_TIMESTAMP
                                  AND attempts < 5
                                """,
                                (otp_id,),
                            )

                            if cursor.rowcount != 1:
                                auth_error = (
                                    401,
                                    "Email verification code is invalid, expired or already used.",
                                )

                        if auth_error is None:
                            cursor.execute(
                                """
                                INSERT INTO devices (
                                    organisation_id,
                                    user_id,
                                    device_name,
                                    device_type,
                                    public_key,
                                    status
                                )
                                SELECT
                                    organisation_id,
                                    id,
                                    %s,
                                    'browser',
                                    %s,
                                    'pending'
                                FROM users
                                WHERE organisation_id = %s
                                  AND id = %s
                                  AND is_active = TRUE
                                RETURNING id, status, registered_at
                                """,
                                (
                                    data.device_name,
                                    data.public_key,
                                    user["organisation_id"],
                                    user["user_id"],
                                ),
                            )

                            device = cursor.fetchone()

                            if device is None:
                                raise HTTPException(
                                    status_code=403,
                                    detail="Device registration could not be completed.",
                                )

                    if auth_error is None:
                        clear_login_rate_limit(
                            connection,
                            data.organisation_id,
                            data.email,
                            client_ip,
                        )

    if auth_error is not None:
        status_code, detail = auth_error
        headers = (
            {"Retry-After": str(retry_after)}
            if status_code == 429
            else None
        )
        raise HTTPException(
            status_code=status_code,
            detail=detail,
            headers=headers,
        )

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
        )

    if device is None:
        raise HTTPException(
            status_code=403,
            detail="Device registration could not be completed.",
        )

    return {
        "message": "Browser device registration submitted. Waiting for administrator approval.",
        "device_id": str(device[0]),
        "status": device[1],
        "registered_at": device[2].isoformat(),
        "user": {
            "user_id": str(user["user_id"]),
            "email": user["email"],
            "name": user["full_name"],
        },
    }
@app.post("/devices/register", status_code=201, deprecated=True)
def device_registration(
    device: DeviceRegistration,
    authorization: str | None = Header(default=None),
):
    """Legacy device registration endpoint.

    DEPRECATED: use ``/auth/devices/register`` instead, which authenticates
    the user by password + email OTP + optional MFA before registering a
    browser device. This endpoint is kept only for the legacy test suite and
    is now secured: it requires a valid session for the user named in the
    request body and refuses to register a device for any other user.
    """
    user = get_current_user(authorization, require_device_proof=False)
    if user["user_id"] != device.user_id or user["organisation_id"] != device.organisation_id:
        raise HTTPException(
            status_code=403,
            detail="You can only register a device for your own authenticated account",
        )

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

    require_permission(
        authorization,
        organisation_id,
        "devices.view",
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

    require_permission(
        authorization,
        organisation_id,
        "devices.manage",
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

    require_permission(
        authorization,
        organisation_id,
        "devices.manage",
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
    user = get_current_user(authorization, require_device_proof=False)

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
    user = get_current_user(authorization, require_device_proof=False)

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

    require_permission(
        authorization,
        organisation_id,
        "dashboard.view",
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

    require_permission(
        authorization,
        organisation_id,
        "dashboard.view",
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

    user = require_permission(authorization, None, "demo.run")

    # Verify the target session belongs to the calling user (not just the org).
    # Without this check a user with demo.run could trigger scenarios on
    # another user's session inside the same organisation.
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT user_id
                FROM sessions
                WHERE organisation_id = %s AND id = %s
                """,
                (user["organisation_id"], session_id),
            )
            row = cursor.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Session not found in your organisation")
        if row[0] != user["user_id"]:
            try:
                record_security_event(
                    connection,
                    organisation_id=user["organisation_id"],
                    event_type="demo_cross_user_attempt",
                    risk_score=40,
                    decision="deny",
                    user_id=user["user_id"],
                    session_id=session_id,
                    details={"reason": "session_belongs_to_another_user"},
                )
            except Exception:  # pragma: no cover
                pass
            raise HTTPException(status_code=403, detail="You can only run demo scenarios on your own sessions")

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
def hospital_records(
    authorization: str | None = Header(default=None),
):
    """Return only records belonging to the authenticated user's organisation."""
    user = get_current_user(authorization)
    role = user["role"]
    with get_connection() as permission_connection:
        permissions = get_user_permissions(
            permission_connection,
            user["organisation_id"],
            user["user_id"],
        )
    can_view_all_patients = "patients.view_all" in permissions
    can_view_all_record_types = "records.view_all_types" in permissions
    can_view_nursing_types = "records.view_nursing_types" in permissions
    if not can_view_all_patients and "patients.view_assigned" not in permissions:
        raise HTTPException(status_code=403, detail="Hospital record access is not permitted for this role")

    with get_connection() as connection:
        with connection.cursor() as cursor:
            role_filter = ""
            params: list[Any] = [user["organisation_id"]]
            if not can_view_all_patients:
                role_filter = """
                    AND EXISTS (
                        SELECT 1 FROM patient_assignments pa
                        WHERE pa.organisation_id = p.organisation_id
                          AND pa.patient_id = p.id
                          AND pa.user_id = %s
                    )
                """
                params.append(user["user_id"])
            cursor.execute(
                f"""SELECT p.id, p.patient_code, p.full_name, p.age,
                           p.sex, p.department, r.id, r.record_type,
                           r.content, r.created_at, r.created_by
                    FROM patients p
                    LEFT JOIN patient_records r
                      ON r.organisation_id = p.organisation_id
                     AND r.patient_id = p.id
                    WHERE p.organisation_id = %s {role_filter}
                    ORDER BY p.patient_code, r.created_at DESC""",
                tuple(params),
            )
            rows = cursor.fetchall()

    patients: dict[str, dict[str, Any]] = {}
    for row in rows:
        patient_id = str(row[0])
        if patient_id not in patients:
            patients[patient_id] = {
                "patient_id": patient_id,
                "patient_code": row[1],
                "full_name": row[2],
                "age": row[3],
                "sex": row[4],
                "department": row[5],
                "records": [],
            }
        if row[6] is not None:
            if not can_view_all_record_types and not (
                can_view_nursing_types and row[7] in NURSING_RECORD_TYPES
            ):
                continue
            patients[patient_id]["records"].append({
                "record_id": str(row[6]),
                "record_type": row[7],
                "content": row[8],
                "created_at": row[9],
                "created_by": str(row[10]),
            })
    return {
        "message": "Access granted by AdaptiveTrust",
        "application": "Demo Hospital Records",
        "role": role,
        "records": list(patients.values()),
    }

# ---------------------------------
# ORGANISATION LOCATION MANAGEMENT
# ---------------------------------

@app.post("/locations/{organisation_id}/buildings", status_code=201)
def create_building(
    organisation_id: UUID,
    data: BuildingCreate,
    authorization: str | None = Header(default=None),
):
    require_permission(authorization, organisation_id, "locations.manage")

    if (data.latitude is None) != (data.longitude is None):
        raise HTTPException(
            status_code=422,
            detail="Latitude and longitude must be provided together",
        )

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """INSERT INTO organisation_buildings
                   (organisation_id, name, address, city, country, latitude, longitude)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)
                   RETURNING id, name, address, city, country, latitude, longitude""",
                (
                    organisation_id, data.name, data.address, data.city,
                    data.country, data.latitude, data.longitude,
                ),
            )
            row = cursor.fetchone()

    return {
        "id": str(row[0]), "name": row[1], "address": row[2],
        "city": row[3], "country": row[4],
        "latitude": row[5], "longitude": row[6],
    }


@app.post("/locations/{organisation_id}/floors", status_code=201)
def create_floor(
    organisation_id: UUID,
    data: FloorCreate,
    authorization: str | None = Header(default=None),
):
    require_permission(authorization, organisation_id, "locations.manage")
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """INSERT INTO location_floors
                   (organisation_id, building_id, name, floor_number)
                   SELECT %s, b.id, %s, %s FROM organisation_buildings b
                   WHERE b.organisation_id = %s AND b.id = %s
                   RETURNING id, name, floor_number""",
                (organisation_id, data.name, data.floor_number, organisation_id, data.building_id),
            )
            row = cursor.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Building not found in this organisation")
    return {"id": str(row[0]), "name": row[1], "floor_number": row[2]}


@app.post("/locations/{organisation_id}/zones", status_code=201)
def create_zone(
    organisation_id: UUID,
    data: ZoneCreate,
    authorization: str | None = Header(default=None),
):
    require_permission(authorization, organisation_id, "locations.manage")
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """INSERT INTO location_zones
                   (organisation_id, floor_id, name, zone_type)
                   SELECT %s, f.id, %s, %s FROM location_floors f
                   WHERE f.organisation_id = %s AND f.id = %s
                   RETURNING id, name, zone_type""",
                (organisation_id, data.name, data.zone_type, organisation_id, data.floor_id),
            )
            row = cursor.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Floor not found in this organisation")
    return {"id": str(row[0]), "name": row[1], "zone_type": row[2]}




@app.get("/locations/{organisation_id}/hierarchy")
def get_location_hierarchy(
    organisation_id: UUID,
    authorization: str | None = Header(default=None),
):
    require_permission(authorization, organisation_id, "locations.view")

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    b.id, b.name, b.city, b.country,
                    b.latitude, b.longitude,
                    f.id, f.name, f.floor_number,
                    z.id, z.name, z.zone_type
                FROM organisation_buildings b
                LEFT JOIN location_floors f
                    ON f.organisation_id = b.organisation_id
                    AND f.building_id = b.id
                LEFT JOIN location_zones z
                    ON z.organisation_id = f.organisation_id
                    AND z.floor_id = f.id
                WHERE b.organisation_id = %s
                ORDER BY b.name, f.floor_number, z.name
                """,
                (organisation_id,),
            )
            rows = cursor.fetchall()

    buildings: dict[str, dict[str, Any]] = {}

    for row in rows:
        bid = str(row[0])

        building = buildings.setdefault(
            bid,
            {
                "id": bid,
                "name": row[1],
                "city": row[2],
                "country": row[3],
                "latitude": row[4],
                "longitude": row[5],
                "floors": {},
            },
        )

        if row[6] is not None:
            fid = str(row[6])

            floor = building["floors"].setdefault(
                fid,
                {
                    "id": fid,
                    "name": row[7],
                    "floor_number": row[8],
                    "zones": [],
                },
            )

            if row[9] is not None:
                floor["zones"].append(
                    {
                        "id": str(row[9]),
                        "name": row[10],
                        "zone_type": row[11],
                    }
                )

    return {
        "buildings": [
            {
                **building,
                "floors": list(building["floors"].values()),
            }
            for building in buildings.values()
        ]
    }




@app.post("/locations/{organisation_id}/qr-tokens", status_code=201)
def issue_location_qr(
    organisation_id: UUID,
    data: QRTokenCreate,
    authorization: str | None = Header(default=None),
):
    admin = require_permission(authorization, organisation_id, "locations.manage")
    with get_connection() as connection:
        return create_qr_token(connection, organisation_id, data.zone_id,
                               admin["user_id"], data.lifetime_minutes)


@app.post("/locations/check-in")
def location_qr_check_in(
    data: QRCheckInRequest,
    authorization: str | None = Header(default=None),
):
    user = get_current_user(authorization)
    with get_connection() as connection:
        return redeem_qr_token(connection, user["organisation_id"],
                                user["user_id"], user["session_id"], data.qr_token)


@app.get("/locations/{organisation_id}/history")
def location_history(
    organisation_id: UUID,
    limit: int = 100,
    authorization: str | None = Header(default=None),
):
    require_permission(authorization, organisation_id, "locations.view")
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """SELECT o.id, o.user_id, u.full_name, o.session_id, o.source,
                          o.latitude, o.longitude, o.country, o.city, b.name, f.name,
                          z.name, o.observed_at, o.metadata
                   FROM location_observations o
                   JOIN users u ON u.id = o.user_id AND u.organisation_id = o.organisation_id
                   LEFT JOIN organisation_buildings b ON b.id = o.building_id AND b.organisation_id = o.organisation_id
                   LEFT JOIN location_floors f ON f.id = o.floor_id AND f.organisation_id = o.organisation_id
                   LEFT JOIN location_zones z ON z.id = o.zone_id AND z.organisation_id = o.organisation_id
                   WHERE o.organisation_id = %s
                   ORDER BY o.observed_at DESC LIMIT %s""",
                (organisation_id, limit),
            )
            rows = cursor.fetchall()
    return {"observations": [
        {"id": str(r[0]), "user_id": str(r[1]), "user_name": r[2],
         "session_id": str(r[3]) if r[3] else None, "source": r[4],
         "latitude": r[5], "longitude": r[6], "country": r[7], "city": r[8],
         "city": r[8], "building": r[9], "floor": r[10], "zone": r[11],
         "building": r[9], "floor": r[10], "zone": r[11],
         "observed_at": r[12], "metadata": r[13]} for r in rows
    ]}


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
    require_permission(
        authorization,
        organisation_id,
        "monitoring.view",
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
    require_permission(
        authorization,
        organisation_id,
        "monitoring.view",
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
    require_permission(
        authorization,
        organisation_id,
        "monitoring.view",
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


@app.get("/policies/{organisation_id}")
def read_security_policy(
    organisation_id: UUID,
    authorization: str | None = Header(default=None),
):
    admin = require_permission(authorization, organisation_id, "policies.view")

    with get_connection() as connection:
        policy = get_organisation_policy(
            connection,
            organisation_id,
        )

    return {"policy": policy}


@app.put("/policies/{organisation_id}")
def save_security_policy(
    organisation_id: UUID,
    data: SecurityPolicyUpdate,
    authorization: str | None = Header(default=None),
):
    admin = require_permission(authorization, organisation_id, "policies.manage")

    try:
        with get_connection() as connection:
            policy = update_organisation_policy(
                connection=connection,
                organisation_id=organisation_id,
                changed_by=admin["user_id"],
                policy_data=data.model_dump(),
            )
    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        ) from error

    return {
        "message": "Organisation security policy updated.",
        "policy": policy,
    }


@app.get("/policies/{organisation_id}/history")
def read_security_policy_history(
    organisation_id: UUID,
    authorization: str | None = Header(default=None),
):
    require_permission(authorization, organisation_id, "policies.view")

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    id,
                    changed_by,
                    previous_values,
                    new_values,
                    changed_at
                FROM organisation_policy_audit
                WHERE organisation_id = %s
                ORDER BY changed_at DESC
                LIMIT 100
                """,
                (organisation_id,),
            )
            rows = cursor.fetchall()

    return {
        "history": [
            {
                "id": str(row[0]),
                "changed_by": str(row[1]),
                "previous_values": row[2],
                "new_values": row[3],
                "changed_at": row[4],
            }
            for row in rows
        ]
    }


# ---------------------------------
# USER REGISTRATION AND APPROVAL
# ---------------------------------

    # A registration request can ask only for a role that the organisation allows.
class UserRegistration(BaseModel):
    organisation_id: UUID
    full_name: str = Field(min_length=2, max_length=150)
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(min_length=2, max_length=20, pattern=r"^[a-z][a-z0-9_]{1,19}$")

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        value = value.strip().lower()
        if "@" not in value or "." not in value.split("@")[-1]:
            raise ValueError("Enter a valid email address")
        return value


@app.post("/auth/register", status_code=201)
def register_user(data: UserRegistration, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent", "")
    with get_connection() as connection:
        if not is_self_registerable_role(
            connection,
            data.organisation_id,
            data.role,
        ):
            try:
                record_pre_auth_event(
                    connection,
                    event_type="registration_blocked_role",
                    decision="deny",
                    risk_score=20,
                    organisation_id=data.organisation_id,
                    ip=client_ip,
                    user_agent=user_agent,
                    details={"role": data.role},
                )
            except Exception:  # pragma: no cover
                pass
            raise HTTPException(
                status_code=400,
                detail="This role cannot be requested at registration",
            )

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT id
                FROM users
                WHERE organisation_id = %s
                  AND LOWER(email) = LOWER(%s)
                """,
                (data.organisation_id, data.email),
            )

            if cursor.fetchone():
                try:
                    record_pre_auth_event(
                        connection,
                        event_type="registration_duplicate_email",
                        decision="deny",
                        risk_score=10,
                        organisation_id=data.organisation_id,
                        ip=client_ip,
                        user_agent=user_agent,
                        details={"email": data.email},
                    )
                except Exception:  # pragma: no cover
                    pass
                raise HTTPException(
                    status_code=409,
                    detail="An account with this email already exists",
                )

            password_hash = password_hasher.hash(data.password)

            cursor.execute(
                """
                INSERT INTO users (
                    organisation_id,
                    full_name,
                    email,
                    password_hash,
                    role,
                    is_active,
                    access_status
                )
                VALUES (%s, %s, %s, %s, %s, FALSE, 'pending')
                RETURNING id, full_name, email, role
                """,
                (
                    data.organisation_id,
                    data.full_name.strip(),
                    data.email,
                    password_hash,
                    data.role,
                ),
            )

            user = cursor.fetchone()
            try:
                record_security_event(
                    connection,
                    organisation_id=data.organisation_id,
                    event_type="user_registered_pending",
                    risk_score=0,
                    decision="allow",
                    user_id=user[0],
                    details={"role": data.role, "email": data.email},
                )
            except Exception:  # pragma: no cover
                pass

    return {
        "message": "Registration submitted. Waiting for administrator approval.",
        "user": {
            "user_id": str(user[0]),
            "full_name": user[1],
            "email": user[2],
            "role": user[3],
            "status": "pending_approval",
        },
    }


@app.get("/organisations/{organisation_id}/users/pending")
def list_pending_users(
    organisation_id: UUID,
    authorization: str | None = Header(default=None),
):

    require_permission(authorization, organisation_id, "users.view_pending")

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, full_name, email, role, created_at
                FROM users
                WHERE organisation_id = %s
                  AND access_status = 'pending'
                ORDER BY created_at ASC
                """,
                (organisation_id,),
            )

            users = cursor.fetchall()

    return [
        {
            "user_id": str(user[0]),
            "full_name": user[1],
            "email": user[2],
            "role": user[3],
            "created_at": user[4].isoformat(),
        }
        for user in users
    ]


@app.post("/organisations/{organisation_id}/users/{user_id}/approve")
def approve_registered_user(
    organisation_id: UUID,
    user_id: UUID,
    authorization: str | None = Header(default=None),
):

    require_permission(authorization, organisation_id, "users.approve")

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE users
                SET is_active = TRUE, access_status = 'approved'
                WHERE organisation_id = %s
                  AND id = %s
                  AND access_status = 'pending'
                  AND role IN (
                      SELECT key FROM roles
                      WHERE organisation_id = %s
                        AND self_registerable = TRUE
                  )
                  AND is_active = FALSE
                RETURNING id
                """,
                (organisation_id, user_id, organisation_id),
            )

            approved = cursor.fetchone()

    if not approved:
        raise HTTPException(
            status_code=404,
            detail="Pending registration not found",
        )

    return {
        "message": "User registration approved",
        "user_id": str(user_id),
    }



# Only an organisation user with the approval permission can reject a pending request.
@app.post("/organisations/{organisation_id}/users/{user_id}/reject")
def reject_registered_user(
    organisation_id: UUID,
    user_id: UUID,
    authorization: str | None = Header(default=None),
):
    require_permission(authorization, organisation_id, "users.approve")
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE users
                SET access_status = 'rejected', is_active = FALSE
                WHERE organisation_id = %s
                  AND id = %s
                  AND access_status = 'pending'
                  AND role IN (
                      SELECT key FROM roles
                      WHERE organisation_id = %s AND self_registerable = TRUE
                  )
                RETURNING id
                """,
                (organisation_id, user_id, organisation_id),
            )
            rejected = cursor.fetchone()
    if not rejected:
        raise HTTPException(status_code=404, detail="Pending registration not found")
    return {"message": "User registration rejected", "user_id": str(user_id)}


# ---------------------------------
# ORGANISATION PROFILE AND ACCESS CONTROL (RBAC)
# ---------------------------------

class RoleCreate(BaseModel):
    key: str = Field(min_length=2, max_length=20)
    display_name: str = Field(min_length=2, max_length=80)
    description: str = Field(default="", max_length=300)
    permissions: list[str] = Field(default_factory=list, max_length=60)
    self_registerable: StrictBool = False


class RolePermissionsUpdate(BaseModel):
    permissions: list[str] = Field(max_length=60)
    self_registerable: StrictBool | None = None


class UserRoleUpdate(BaseModel):
    role: str = Field(min_length=2, max_length=20)
    extra_roles: list[str] = Field(default_factory=list, max_length=10)


class BrandingUpdate(BaseModel):
    primary_color: str | None = Field(default=None, max_length=7)
    tagline: str | None = Field(default=None, max_length=120)
    logo_url: str | None = Field(default=None, max_length=500)
    default_theme: Literal["dark", "light"] | None = None

    @field_validator("primary_color")
    @classmethod
    def validate_color(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return value
        import re as _re
        if not _re.fullmatch(r"#[0-9a-fA-F]{6}", value):
            raise ValueError("primary_color must look like #1a9e6b")
        return value.lower()

    @field_validator("logo_url")
    @classmethod
    def validate_logo_url(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return value
        if not value.startswith("https://"):
            raise ValueError("logo_url must start with https://")
        if any(ch in value for ch in " \t\r\n\"'<>\\"):
            raise ValueError("logo_url contains forbidden characters")
        return value


@app.get("/me/permissions")
def my_permissions(
    authorization: str | None = Header(default=None),
):
    """Return the caller's identity, organisation profile and permissions.

    The frontend uses this to build navigation. It is for display only:
    every protected backend route enforces permissions itself.
    """

    user = get_current_user(authorization)

    with get_connection() as connection:
        permissions = get_user_permissions(
            connection,
            user["organisation_id"],
            user["user_id"],
        )
        organisation = get_organisation_profile(
            connection,
            user["organisation_id"],
        )
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT full_name, email
                FROM users
                WHERE organisation_id = %s AND id = %s
                """,
                (user["organisation_id"], user["user_id"]),
            )
            person = cursor.fetchone()

    return {
        "user_id": str(user["user_id"]),
        "full_name": person[0] if person else None,
        "email": person[1] if person else None,
        "role": user["role"],
        "organisation": organisation,
        "permissions": sorted(permissions),
    }


@app.get("/rbac/permissions")
def permission_catalogue(
    authorization: str | None = Header(default=None),
):
    require_permission(authorization, None, "roles.view")

    with get_connection() as connection:
        return get_permission_catalogue(connection)


@app.get("/organisations/{organisation_id}/profile")
def organisation_profile(
    organisation_id: UUID,
    authorization: str | None = Header(default=None),
):
    user = require_permission(authorization, organisation_id, "org.view")

    with get_connection() as connection:
        return get_organisation_profile(connection, user["organisation_id"])


@app.put("/organisations/{organisation_id}/branding")
def organisation_branding(
    organisation_id: UUID,
    data: BrandingUpdate,
    authorization: str | None = Header(default=None),
):
    user = require_permission(
        authorization, organisation_id, "org.settings.manage"
    )

    provided = data.model_fields_set - {"default_theme"}

    with get_connection() as connection:
        current = get_organisation_profile(connection, user["organisation_id"])
        branding = dict(current["branding"])
        for field in provided:
            value = getattr(data, field)
            if value in (None, ""):
                branding.pop(field, None)
            else:
                branding[field] = value

        return update_organisation_branding(
            connection,
            user["organisation_id"],
            user["user_id"],
            user["session_id"],
            branding,
            data.default_theme,
        )


@app.get("/organisations/{organisation_id}/roles")
def organisation_roles(
    organisation_id: UUID,
    authorization: str | None = Header(default=None),
):
    user = require_permission(authorization, organisation_id, "roles.view")

    with get_connection() as connection:
        return list_roles(connection, user["organisation_id"])


@app.post("/organisations/{organisation_id}/roles", status_code=201)
def organisation_create_role(
    organisation_id: UUID,
    data: RoleCreate,
    authorization: str | None = Header(default=None),
):
    user = require_permission(authorization, organisation_id, "roles.manage")

    with get_connection() as connection:
        return create_role(
            connection,
            user["organisation_id"],
            user,
            data.key,
            data.display_name.strip(),
            data.description.strip(),
            data.permissions,
            data.self_registerable,
        )


@app.put("/organisations/{organisation_id}/roles/{role_id}/permissions")
def organisation_set_role_permissions(
    organisation_id: UUID,
    role_id: UUID,
    data: RolePermissionsUpdate,
    authorization: str | None = Header(default=None),
):
    user = require_permission(authorization, organisation_id, "roles.manage")

    with get_connection() as connection:
        return set_role_permissions(
            connection,
            user["organisation_id"],
            role_id,
            user,
            data.permissions,
            data.self_registerable,
        )


@app.put("/organisations/{organisation_id}/users/{user_id}/role")
def organisation_set_user_role(
    organisation_id: UUID,
    user_id: UUID,
    data: UserRoleUpdate,
    authorization: str | None = Header(default=None),
):
    user = require_permission(authorization, organisation_id, "roles.manage")

    with get_connection() as connection:
        return set_user_roles(
            connection,
            user["organisation_id"],
            user_id,
            user,
            data.role,
            data.extra_roles,
        )


@app.get("/public/organisations/{organisation_id}/registration-roles")
def registration_roles(organisation_id: UUID):
    """Unauthenticated: roles a person may request when registering.

    Returns only self-registerable (non-privileged) roles.
    """

    with get_connection() as connection:
        return get_registration_roles(connection, organisation_id)


# ---------------------------------
# ML MODEL HEALTH (Platform Super Admin)
# ---------------------------------

@app.get("/platform/ml/health")
def platform_ml_health(authorization: str | None = Header(default=None)):
    """Health and metadata for the deployed anomaly-detection model.

    Returns:
    * whether the artifact is present and valid
    * model_version, sample_count, trained_at, distance_threshold, feature_names
    * the most recent ml_model_runs audit row (if the table exists)
    * recent inference behaviour from security_events (last 24h decision counts
      for events where ml_assessment was non-null) — used as a basic
      drift/false-positive signal.
    """
    # Authenticate via the platform-admin pathway (separate from tenant auth).
    from onboarding import _platform_admin
    from fastapi import Request
    # _platform_admin requires (authorization, request) in newer signature,
    # but here we only need the token check, so call without request logging.
    try:
        admin = _platform_admin(authorization, None)
    except TypeError:
        admin = _platform_admin(authorization)

    from pathlib import Path
    from ml.model_registry import DEFAULT_MODEL_PATH, load_model, ModelArtifactError
    artifact_path: Path = DEFAULT_MODEL_PATH
    health: dict[str, Any] = {
        "artifact_path": str(artifact_path),
        "artifact_exists": artifact_path.exists(),
        "artifact_size_bytes": artifact_path.stat().st_size if artifact_path.exists() else 0,
        "validated": False,
        "model_version": None,
        "sample_count": None,
        "trained_at": None,
        "distance_threshold": None,
        "feature_names": [],
        "error": None,
        "audited_by_admin": admin["email"],
    }
    if artifact_path.exists():
        try:
            model = load_model(artifact_path)
            health.update({
                "validated": True,
                "model_version": model["model_version"],
                "sample_count": model["sample_count"],
                "trained_at": model["trained_at"],
                "distance_threshold": model["distance_threshold"],
                "feature_names": list(model["feature_names"]),
            })
        except (ModelArtifactError, Exception) as exc:
            health["error"] = f"{type(exc).__name__}: {exc}"

    # Best-effort: pull the latest ml_model_runs audit row.
    try:
        with get_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT model_version, algorithm, dataset_version, sample_count,
                       distance_threshold, evaluation, trained_by, trained_at, notes
                FROM ml_model_runs
                ORDER BY trained_at DESC
                LIMIT 1
                """
            )
            row = cur.fetchone()
            if row:
                health["latest_audit_run"] = {
                    "model_version": row[0],
                    "algorithm": row[1],
                    "dataset_version": row[2],
                    "sample_count": row[3],
                    "distance_threshold": float(row[4]) if row[4] is not None else None,
                    "evaluation": row[5],
                    "trained_by": row[6],
                    "trained_at": row[7].isoformat() if row[7] else None,
                    "notes": row[8],
                }
            else:
                health["latest_audit_run"] = None

            # Basic drift signal: count gateway events in the last 24h whose
            # details include an ml_assessment block.
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE (details->'ml_assessment') IS NOT NULL
                                       AND (details->'ml_assessment'->>'is_anomaly')::boolean = TRUE) AS ml_anomalies,
                    COUNT(*) FILTER (WHERE decision = 'deny') AS denies,
                    COUNT(*) FILTER (WHERE decision = 'restrict') AS restricts
                FROM security_events
                WHERE created_at > CURRENT_TIMESTAMP - INTERVAL '24 hours'
                """
            )
            drift_row = cur.fetchone()
            health["recent_24h"] = {
                "total_events": drift_row[0] if drift_row else 0,
                "ml_flagged_anomalies": drift_row[1] if drift_row else 0,
                "deny_decisions": drift_row[2] if drift_row else 0,
                "restrict_decisions": drift_row[3] if drift_row else 0,
            }
    except Exception as exc:
        health["audit_db_error"] = f"{type(exc).__name__}: {exc}"

    return health


from onboarding import router as onboarding_router
app.include_router(onboarding_router)
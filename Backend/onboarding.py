"""Platform-level organisation onboarding for AdaptiveTrust.

Platform admins are deliberately separate from tenant users and sessions.
"""
from __future__ import annotations
import ipaddress
import hashlib
import hmac
import os
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from argon2.exceptions import InvalidHashError, VerificationError
from auth import password_hasher
from database import get_connection, hash_token
from rate_limiter import check_public_rate_limit, record_public_rate_limit_attempt, clear_public_rate_limit

router = APIRouter(tags=["organisation onboarding"])

def get_client_ip(request: Request):
    if not request.client:
        return None

    try:
        return str(ipaddress.ip_address(request.client.host))
    except ValueError:
        return None
    
def _send_invitation_email(to_email: str, full_name: str, organisation_name: str, invitation_url: str) -> None:
    import smtplib
    import ssl
    from email.message import EmailMessage

    host = os.getenv("SMTP_HOST")
    username = os.getenv("SMTP_USERNAME")
    password = os.getenv("SMTP_PASSWORD")
    from_email = os.getenv("SMTP_FROM_EMAIL")
    if not host or not username or not password or not from_email:
        raise RuntimeError("SMTP configuration is incomplete.")
    try:
        port = int(os.getenv("SMTP_PORT", "587"))
    except ValueError as exc:
        raise RuntimeError("SMTP_PORT must be a valid port number.") from exc
    message = EmailMessage()
    message["Subject"] = f"You're invited to administer {organisation_name} on AdaptiveTrust"
    message["From"] = from_email
    message["To"] = to_email
    message.set_content(
        f"Hello {full_name},\n\nYou have been invited to become the first administrator of "
        f"{organisation_name} on AdaptiveTrust.\n\nAccept your invitation within 3 days:\n"
        f"{invitation_url}\n\nIf you were not expecting this invitation, ignore this email.\n"
    )
    context = ssl.create_default_context()
    if os.getenv("SMTP_USE_SSL", "false").lower() == "true":
        with smtplib.SMTP_SSL(host, port, timeout=15, context=context) as server:
            server.login(username, password)
            server.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(username, password)
            server.send_message(message)


class PlatformBootstrap(BaseModel):
    bootstrap_secret: str = Field(min_length=32, max_length=256)
    full_name: str = Field(min_length=2, max_length=150)
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if "@" not in value or "." not in value.rsplit("@", 1)[-1]:
            raise ValueError("Enter a valid email address")
        return value


class PlatformLogin(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class OrganisationApplication(BaseModel):
    organisation_name: str = Field(min_length=2, max_length=150)
    organisation_type: Literal["hospital", "college", "school", "office", "enterprise", "other"]
    official_email: str = Field(min_length=5, max_length=255)
    domain: str = Field(min_length=3, max_length=255)
    contact_name: str = Field(min_length=2, max_length=150)
    contact_phone: str | None = Field(default=None, max_length=30)
    address: str | None = Field(default=None, max_length=2000)
    city: str | None = Field(default=None, max_length=100)
    country: str | None = Field(default=None, max_length=100)
    website: str | None = Field(default=None, max_length=255)
    first_admin_name: str = Field(min_length=2, max_length=150)
    first_admin_email: str = Field(min_length=5, max_length=255)

    @field_validator("official_email", "first_admin_email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if "@" not in value or "." not in value.rsplit("@", 1)[-1]:
            raise ValueError("Enter a valid email address")
        return value

    @field_validator("domain")
    @classmethod
    def normalize_domain(cls, value: str) -> str:
        value = value.strip().lower().removeprefix("https://").removeprefix("http://").strip("/")
        if not value or " " in value or "." not in value or "@" in value:
            raise ValueError("Enter a valid organisation domain, such as example.org")
        return value


class ReviewDecision(BaseModel):
    notes: str | None = Field(default=None, max_length=2000)


class InvitationAcceptance(BaseModel):
    token: str = Field(min_length=32, max_length=256)
    password: str = Field(min_length=12, max_length=128)
    public_key: str = Field(min_length=40, max_length=256)
    device_name: str = Field(default="First admin browser", min_length=2, max_length=120)


def _platform_admin(authorization: str | None) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Platform session required")
    raw = authorization[7:].strip()
    if not raw:
        raise HTTPException(status_code=401, detail="Platform session required")
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT a.id, a.email, a.full_name
               FROM platform_admin_sessions s
               JOIN platform_admins a ON a.id = s.platform_admin_id
               WHERE s.token_hash = %s AND s.revoked_at IS NULL
                 AND s.expires_at > CURRENT_TIMESTAMP AND a.is_active = TRUE""",
            (hash_token(raw),),
        )
        row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid or expired platform session")
    return {"id": row[0], "email": row[1], "full_name": row[2]}


@router.get("/platform/status")
def platform_status() -> dict[str, bool]:
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT EXISTS(SELECT 1 FROM platform_admins)")
        initialized = bool(cur.fetchone()[0])
    return {"initialized": initialized}


@router.post("/platform/bootstrap", status_code=201)
def bootstrap_platform_admin(data: PlatformBootstrap) -> dict[str, str]:
    configured = os.getenv("PLATFORM_ADMIN_BOOTSTRAP_SECRET", "")
    if len(configured) < 32 or not hmac.compare_digest(data.bootstrap_secret, configured):
        raise HTTPException(status_code=403, detail="Invalid bootstrap secret")
    password_hash = password_hasher.hash(data.password)
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(731904261)")
        cur.execute("SELECT EXISTS(SELECT 1 FROM platform_admins)")
        if cur.fetchone()[0]:
            raise HTTPException(status_code=409, detail="Platform administrator is already initialized")
        cur.execute(
            """INSERT INTO platform_admins (email, password_hash, full_name)
               VALUES (%s, %s, %s) RETURNING id""",
            (data.email, password_hash, data.full_name.strip()),
        )
        admin_id = cur.fetchone()[0]
    return {"message": "Platform administrator initialized", "admin_id": str(admin_id)}


@router.post("/platform/login")
def platform_login(data: PlatformLogin, request: Request) -> dict[str, Any]:
    client_ip = get_client_ip(request) or "unknown"
    limit_key = f"platform-login-account:{client_ip}:{data.email.strip().lower()}"
    ip_limit_key = f"platform-login-ip:{client_ip}"
    failed = False
    with get_connection() as conn:
        wait = max(check_public_rate_limit(conn, limit_key, 5, 900), check_public_rate_limit(conn, ip_limit_key, 15, 900))
        if wait:
            raise HTTPException(status_code=429, detail=f"Too many login attempts. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, email, full_name, password_hash FROM platform_admins WHERE lower(email)=lower(%s) AND is_active=TRUE",
                (data.email.strip().lower(),),
            )
            row = cur.fetchone()
            if row is None:
                failed = True
            else:
                try:
                    valid = password_hasher.verify(row[3], data.password)
                except (VerificationError, InvalidHashError, TypeError):
                    valid = False
                if not valid:
                    failed = True
                else:
                    token = secrets.token_urlsafe(48)
                    cur.execute(
                        """INSERT INTO platform_admin_sessions
                           (platform_admin_id, token_hash, expires_at, last_ip, last_user_agent)
                           VALUES (%s, %s, %s, %s, %s)""",
                        (row[0], hash_token(token), datetime.now(timezone.utc) + timedelta(hours=8),
                         client_ip, request.headers.get("user-agent", "")[:1000]),
                    )
                    cur.execute("UPDATE platform_admins SET last_login_at=CURRENT_TIMESTAMP WHERE id=%s", (row[0],))
                    clear_public_rate_limit(conn, limit_key)
                    return {"access_token": token, "token_type": "bearer", "expires_in": 28800,
                            "admin": {"id": str(row[0]), "email": row[1], "full_name": row[2]}}
    with get_connection() as limit_conn:
        record_public_rate_limit_attempt(limit_conn, limit_key, 900)
        record_public_rate_limit_attempt(limit_conn, ip_limit_key, 900)
    raise HTTPException(status_code=401, detail="Invalid email or password")


@router.post("/platform/logout")
def platform_logout(authorization: str | None = Header(default=None)) -> dict[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Platform session required")
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute("UPDATE platform_admin_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE token_hash=%s AND revoked_at IS NULL",
                    (hash_token(authorization[7:].strip()),))
    return {"message": "Platform session revoked"}


@router.post("/organisations/apply", status_code=201)
def submit_application(data: OrganisationApplication, request: Request) -> dict[str, str]:
    client_ip = get_client_ip(request) or "unknown"
    limit_key = f"organisation-apply-email:{client_ip}:{data.official_email}"
    ip_limit_key = f"organisation-apply-ip:{client_ip}"
    duplicate = False
    app_id = None
    with get_connection() as conn, conn.cursor() as cur:
        wait = max(check_public_rate_limit(conn, limit_key, 3, 3600), check_public_rate_limit(conn, ip_limit_key, 10, 3600))
        if wait:
            raise HTTPException(status_code=429, detail=f"Too many applications. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})
        record_public_rate_limit_attempt(conn, limit_key, 3600)
        record_public_rate_limit_attempt(conn, ip_limit_key, 3600)
        cur.execute(
            """SELECT id FROM organisation_applications
               WHERE status='pending' AND lower(official_email)=lower(%s)
               LIMIT 1""", (data.official_email,)
        )
        duplicate = cur.fetchone() is not None
        if not duplicate:
            cur.execute(
                """INSERT INTO organisation_applications
                   (organisation_name, organisation_type, official_email, domain, contact_name,
                    contact_phone, address, city, country, website, first_admin_name, first_admin_email)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                (data.organisation_name.strip(), data.organisation_type, data.official_email, data.domain,
                 data.contact_name.strip(), data.contact_phone, data.address, data.city,
                 data.country, data.website, data.first_admin_name.strip(), data.first_admin_email),
            )
            app_id = cur.fetchone()[0]
    if duplicate:
        raise HTTPException(status_code=409, detail="A pending application already exists for this official email")
    return {"message": "Application submitted for review", "application_id": str(app_id), "status": "pending"}


@router.get("/platform/applications")
def list_applications(status: Literal["pending", "approved", "rejected"] = "pending",
                      authorization: str | None = Header(default=None)) -> dict[str, Any]:
    _platform_admin(authorization)
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, organisation_name, organisation_type, official_email,
                      contact_name, contact_phone, city, country, domain, first_admin_name,
                      first_admin_email, status, created_at, organisation_id, review_notes,
                      (SELECT o.is_active FROM organisations o WHERE o.id=organisation_applications.organisation_id)
               FROM organisation_applications WHERE status=%s ORDER BY created_at DESC LIMIT 200""", (status,)
        )
        rows = cur.fetchall()
    keys = ("application_id", "organisation_name", "organisation_type", "official_email", "contact_name",
            "contact_phone", "city", "country", "domain", "first_admin_name", "first_admin_email", "status",
            "created_at", "organisation_id", "review_notes", "organisation_active")
    return {"applications": [dict(zip(keys, (str(v) if isinstance(v, UUID) else v for v in row))) for row in rows]}


@router.post("/platform/applications/{application_id}/approve")
# Approve the application, create the organisation and invite its first administrator.
def approve_application(application_id: UUID, request: Request,
                        authorization: str | None = Header(default=None)) -> dict[str, str]:
    admin = _platform_admin(authorization)
    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires = datetime.now(timezone.utc) + timedelta(days=3)
    frontend = os.getenv("FRONTEND_BASE_URL", "http://localhost:5173").rstrip("/")
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT organisation_name, organisation_type, first_admin_name, first_admin_email, domain
                       FROM organisation_applications WHERE id=%s AND status='pending' FOR UPDATE""", (application_id,))
        app = cur.fetchone()
        if app is None:
            raise HTTPException(status_code=404, detail="Pending application not found")
        org_code = "AT-" + secrets.token_hex(5).upper()
        cur.execute(
            """INSERT INTO organisations
               (name, organisation_type, branding, default_theme, organisation_code, domain)
               VALUES (%s,%s,'{}'::jsonb,'dark',%s,%s)
               RETURNING id, organisation_code""",
            (app[0], app[1], org_code, app[4]),
        )
        org_id, org_code = cur.fetchone()
        cur.execute(
            """INSERT INTO organisation_invitations
               (organisation_id, application_id, email, full_name, token_hash, expires_at, created_by)
               VALUES (%s,%s,%s,%s,%s,%s,%s)""",
            (org_id, application_id, app[3], app[2], token_hash, expires, admin["id"]),
        )
        cur.execute(
            """UPDATE organisation_applications SET status='approved', reviewed_by=%s,
               reviewed_at=CURRENT_TIMESTAMP, organisation_id=%s WHERE id=%s""",
            (admin["id"], org_id, application_id),
        )
        invitation_url = f"{frontend}/accept-invitation#token={token}"
        try:
            _send_invitation_email(app[3], app[2], app[0], invitation_url)
        except (RuntimeError, smtplib.SMTPException, OSError) as exc:
            # The surrounding transaction rolls back the organisation, invitation,
            # and application approval when delivery cannot be confirmed.
            raise HTTPException(status_code=503, detail="Invitation email delivery failed. Check SMTP configuration and try again.") from exc
    return {"message": "Organisation approved and first-admin invitation emailed",
            "organisation_id": str(org_id), "organisation_code": org_code,
            "invitation_expires_at": expires.isoformat()}


@router.post("/platform/applications/{application_id}/reject")
def reject_application(application_id: UUID, data: ReviewDecision,
                       authorization: str | None = Header(default=None)) -> dict[str, str]:
    admin = _platform_admin(authorization)
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """UPDATE organisation_applications SET status='rejected', reviewed_by=%s,
               reviewed_at=CURRENT_TIMESTAMP, review_notes=%s
               WHERE id=%s AND status='pending' RETURNING id""",
            (admin["id"], data.notes, application_id),
        )
        if cur.fetchone() is None:
            raise HTTPException(status_code=404, detail="Pending application not found")
    return {"message": "Application rejected"}


@router.post("/organisations/invitations/accept", status_code=201)
# Accept a valid invitation once, then create the first organisation administrator and browser.
def accept_invitation(data: InvitationAcceptance) -> dict[str, Any]:
    digest = hashlib.sha256(data.token.encode()).hexdigest()
    # Verify Ed25519 public key shape before accepting the invitation.
    import base64
    try:
        public_key_bytes = base64.b64decode(data.public_key, validate=True)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="Invalid device public key") from exc
    if len(public_key_bytes) != 32:
        raise HTTPException(status_code=422, detail="Invalid Ed25519 public key")
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT i.id, i.organisation_id, i.email, i.full_name, o.organisation_code
               FROM organisation_invitations i JOIN organisations o ON o.id=i.organisation_id
               WHERE i.token_hash=%s AND i.accepted_at IS NULL AND i.revoked_at IS NULL
                 AND i.expires_at>CURRENT_TIMESTAMP AND o.is_active=TRUE FOR UPDATE OF i""", (digest,)
        )
        invitation = cur.fetchone()
        if invitation is None:
            raise HTTPException(status_code=400, detail="Invitation is invalid, expired or already used")
        invitation_id, org_id, email, full_name, org_code = invitation
        password_hash = password_hasher.hash(data.password)
        cur.execute("SELECT id FROM users WHERE organisation_id=%s AND lower(email)=lower(%s)", (org_id, email))
        if cur.fetchone():
            raise HTTPException(status_code=409, detail="An account already exists for this invitation")
        cur.execute(
            """INSERT INTO users (organisation_id, full_name, email, password_hash, role, is_active)
               VALUES (%s,%s,%s,%s,'admin',TRUE) RETURNING id""",
            (org_id, full_name, email, password_hash),
        )
        user_id = cur.fetchone()[0]

        # Assign the first administrator to the organisation's admin RBAC role.
        cur.execute(
            """
            INSERT INTO user_roles (organisation_id, user_id, role_id)
            SELECT %s, %s, id
            FROM roles
            WHERE organisation_id = %s AND key = 'admin'
            ON CONFLICT DO NOTHING
            """,
            (org_id, user_id, org_id),
        )

        # The invitation is the identity proof for the first tenant administrator.
        # Their submitted Ed25519 key is bound to the initial browser device.
        cur.execute(
            """INSERT INTO devices (organisation_id, user_id, device_name, device_type, public_key, status)
               VALUES (%s,%s,%s,'browser',%s,'active') RETURNING id""",
            (org_id, user_id, data.device_name, data.public_key),
        )
        device_id = cur.fetchone()[0]
        cur.execute("UPDATE organisation_invitations SET accepted_at=CURRENT_TIMESTAMP WHERE id=%s", (invitation_id,))
    return {"message": "First administrator account activated", "organisation_code": org_code,
            "organisation_id": str(org_id), "user_id": str(user_id), "user_email": email, "device_id": str(device_id),
            "next_step": "Sign in using the invited email and enroll MFA if required by organisation policy."}

@router.post("/platform/organisations/{organisation_id}/status")
# Only a Platform Super Admin can suspend or reactivate an organisation.
def set_organisation_status(
    organisation_id: UUID,
    active: bool,
    authorization: str | None = Header(default=None),
) -> dict[str, str]:
    _platform_admin(authorization)
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE organisations SET is_active=%s WHERE id=%s RETURNING id",
            (active, organisation_id),
        )
        if cur.fetchone() is None:
            raise HTTPException(status_code=404, detail="Organisation not found")
    return {"message": "Organisation reactivated" if active else "Organisation suspended"}


@router.get("/organisations/lookup/{organisation_code}")
def lookup_organisation(organisation_code: str) -> dict[str, str]:
    code = organisation_code.strip().upper()

    if not code or len(code) > 40:
        raise HTTPException(
            status_code=400,
            detail="Invalid organisation code",
        )

    with get_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, name, organisation_type
            FROM organisations
            WHERE upper(organisation_code) = %s
            """,
            (code,),
        )
        organisation = cur.fetchone()

    if organisation is None:
        raise HTTPException(
            status_code=404,
            detail="Organisation not found",
        )

    organisation_id, name, organisation_type = organisation

    return {
        "organisation_id": str(organisation_id),
        "organisation_name": name,
        "organisation_type": organisation_type,
    }
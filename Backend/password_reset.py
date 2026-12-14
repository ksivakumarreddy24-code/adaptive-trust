"""Single-use email password reset for tenant and platform accounts."""
from __future__ import annotations

import ipaddress
import logging
import os
import secrets
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from argon2.exceptions import InvalidHashError, VerificationError

from auth import password_hasher
from rate_limiter import check_public_rate_limit, record_public_rate_limit_attempt

logger = logging.getLogger(__name__)
router = APIRouter(tags=["password reset"])
GENERIC_RESPONSE = {"message": "If the account details match, a password reset email will be sent."}


class ForgotPasswordRequest(BaseModel):
    account_type: Literal["tenant", "platform"] = "tenant"
    email: str = Field(min_length=5, max_length=255)
    organisation_code: str | None = Field(default=None, min_length=3, max_length=20)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=32, max_length=256)
    password: str = Field(min_length=12, max_length=128)


def _client_ip(request: Request) -> str | None:
    if not request.client:
        return None
    try:
        return str(ipaddress.ip_address(request.client.host))
    except ValueError:
        return None


def _send_reset_email(email: str, reset_url: str, platform: bool) -> None:
    host, username = os.getenv("SMTP_HOST"), os.getenv("SMTP_USERNAME")
    password, sender = os.getenv("SMTP_PASSWORD"), os.getenv("SMTP_FROM_EMAIL")
    if not all((host, username, password, sender)):
        raise RuntimeError("SMTP configuration is incomplete")
    port = int(os.getenv("SMTP_PORT", "587"))
    message = EmailMessage()
    message["Subject"] = "AdaptiveTrust password reset"
    message["From"] = sender
    message["To"] = email
    account_label = "Platform administrator" if platform else "organisation account"
    message.set_content(
        f"A password reset was requested for your AdaptiveTrust {account_label}.\n\n"
        f"Use this one-time link within 20 minutes:\n{reset_url}\n\n"
        "If you did not request this, ignore this email."
    )
    context = ssl.create_default_context()
    if os.getenv("SMTP_USE_SSL", "false").lower() == "true":
        with smtplib.SMTP_SSL(host, port, timeout=15, context=context) as server:
            server.login(username, password)
            server.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.ehlo(); server.starttls(context=context); server.ehlo()
            server.login(username, password)
            server.send_message(message)


@router.post("/auth/password/forgot")
def forgot_password(data: ForgotPasswordRequest, request: Request):
    from database import get_connection, hash_token
    ip = _client_ip(request) or "unknown"
    identifier = f"password-reset:{data.account_type}:{ip}:{data.email}:{data.organisation_code or ''}"
    with get_connection() as connection:
        wait = check_public_rate_limit(connection, identifier, 4, 900)
        if wait:
            raise HTTPException(status_code=429, detail=f"Too many requests. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})
        record_public_rate_limit_attempt(connection, identifier, 900)
        account = None
        if data.account_type == "platform":
            with connection.cursor() as cursor:
                cursor.execute("SELECT id, email FROM platform_admins WHERE lower(email)=lower(%s) AND is_active=TRUE", (data.email,))
                account = cursor.fetchone()
            account_type, account_id, org_id = "platform", account[0] if account else None, None
        elif data.organisation_code:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT u.id, u.email, u.organisation_id FROM users u
                       JOIN organisations o ON o.id=u.organisation_id AND o.is_active=TRUE
                       WHERE lower(u.email)=lower(%s) AND upper(o.organisation_code)=upper(%s) AND u.is_active=TRUE""",
                    (data.email, data.organisation_code.strip()),
                )
                account = cursor.fetchone()
            account_type, account_id, org_id = "tenant", account[0] if account else None, account[2] if account else None
        else:
            account_type, account_id, org_id = "tenant", None, None

        if account:
            raw_token = secrets.token_urlsafe(48)
            with connection.cursor() as cursor:
                cursor.execute("UPDATE password_reset_tokens SET used_at=CURRENT_TIMESTAMP WHERE used_at IS NULL AND expires_at > CURRENT_TIMESTAMP AND ((account_type='tenant' AND organisation_id=%s AND user_id=%s) OR (account_type='platform' AND platform_admin_id=%s))", (org_id, account_id, account_id if data.account_type == "platform" else None))
                cursor.execute(
                    """INSERT INTO password_reset_tokens (account_type, organisation_id, user_id, platform_admin_id, token_hash, expires_at, requested_ip)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (account_type, org_id, account_id if account_type == "tenant" else None,
                     account_id if account_type == "platform" else None, hash_token(raw_token),
                     datetime.now(timezone.utc) + timedelta(minutes=20), ip),
                )
            base = os.getenv("PASSWORD_RESET_BASE_URL", "http://localhost:5173/reset-password")
            from urllib.parse import urlencode
            reset_url = f"{base}#{urlencode({'type': account_type, 'token': raw_token})}"
            try:
                _send_reset_email(account[1], reset_url, account_type == "platform")
            except Exception:
                logger.exception("Password reset email could not be sent")
                # Keep the response indistinguishable from an unknown account.
    return GENERIC_RESPONSE


@router.post("/auth/password/reset")
def reset_password(data: ResetPasswordRequest):
    from database import get_connection, hash_token
    token_hash = hash_token(data.token)
    password_hash = password_hasher.hash(data.password)
    with get_connection() as connection, connection.cursor() as cursor:
        cursor.execute(
            """SELECT id, account_type, organisation_id, user_id, platform_admin_id
               FROM password_reset_tokens
               WHERE token_hash=%s AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP
               FOR UPDATE""",
            (token_hash,),
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=400, detail="This reset link is invalid or has expired. Request a new one.")
        reset_id, account_type, organisation_id, user_id, platform_admin_id = row
        if account_type == "tenant":
            cursor.execute("UPDATE users SET password_hash=%s WHERE organisation_id=%s AND id=%s AND is_active=TRUE", (password_hash, organisation_id, user_id))
            if cursor.rowcount != 1:
                raise HTTPException(status_code=400, detail="This reset link is invalid or has expired. Request a new one.")
            cursor.execute("UPDATE sessions SET status='revoked', revoked_at=CURRENT_TIMESTAMP WHERE organisation_id=%s AND user_id=%s AND status='active'", (organisation_id, user_id))
        else:
            cursor.execute("UPDATE platform_admins SET password_hash=%s WHERE id=%s AND is_active=TRUE", (password_hash, platform_admin_id))
            if cursor.rowcount != 1:
                raise HTTPException(status_code=400, detail="This reset link is invalid or has expired. Request a new one.")
            cursor.execute("UPDATE platform_admin_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE platform_admin_id=%s AND revoked_at IS NULL", (platform_admin_id,))
        cursor.execute("UPDATE password_reset_tokens SET used_at=CURRENT_TIMESTAMP WHERE id=%s", (reset_id,))
    return {"message": "Password updated. Sign in again with your new password."}

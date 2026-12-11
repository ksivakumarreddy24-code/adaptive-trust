import hashlib
import hmac
import os
import smtplib
import ssl
from email.message import EmailMessage


def make_otp_hash(
    organisation_id: str,
    user_id: str,
    code: str,
) -> str:
    """Create a keyed hash so the actual OTP is never stored in the database."""

    secret = os.getenv("EMAIL_OTP_SECRET")

    if not secret or len(secret) < 32:
        raise RuntimeError(
            "EMAIL_OTP_SECRET must be configured with at least 32 characters."
        )

    payload = f"{organisation_id}:{user_id}:{code}".encode("utf-8")

    return hmac.new(
        secret.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()


def verify_otp_hash(
    organisation_id: str,
    user_id: str,
    code: str,
    stored_hash: str,
) -> bool:
    """Compare an entered OTP with its stored keyed hash."""

    expected_hash = make_otp_hash(organisation_id, user_id, code)

    return hmac.compare_digest(expected_hash, stored_hash)


def send_enrollment_otp(to_email: str, code: str) -> None:
    """Send a browser-enrollment verification code through SMTP."""

    host = os.getenv("SMTP_HOST")
    port_text = os.getenv("SMTP_PORT", "587")
    username = os.getenv("SMTP_USERNAME")
    password = os.getenv("SMTP_PASSWORD")
    from_email = os.getenv("SMTP_FROM_EMAIL")
    use_ssl = os.getenv("SMTP_USE_SSL", "false").lower() == "true"

    if not host or not username or not password or not from_email:
        raise RuntimeError("SMTP configuration is incomplete.")

    try:
        port = int(port_text)
    except ValueError as exc:
        raise RuntimeError("SMTP_PORT must be a valid port number.") from exc

    message = EmailMessage()
    message["Subject"] = "AdaptiveTrust browser verification code"
    message["From"] = from_email
    message["To"] = to_email
    message.set_content(
        f"""Your AdaptiveTrust browser registration code is:

{code}

This code expires in 10 minutes and can only be used once.

If you did not request this code, you can ignore this email.
"""
    )

    context = ssl.create_default_context()

    if use_ssl:
        with smtplib.SMTP_SSL(
            host,
            port,
            timeout=15,
            context=context,
        ) as server:
            server.login(username, password)
            server.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(username, password)
            server.send_message(message)

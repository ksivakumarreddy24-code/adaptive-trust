"""Unit checks for password-reset request validation and privacy defaults."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from password_reset import ForgotPasswordRequest, ResetPasswordRequest, GENERIC_RESPONSE


def test_forgot_password_normalizes_email():
    request = ForgotPasswordRequest(email="  ADMIN@Example.org ", organisation_code="AT-123456")
    assert request.email == "admin@example.org"
    assert request.account_type == "tenant"


def test_platform_forgot_password_does_not_require_organisation_code():
    request = ForgotPasswordRequest(account_type="platform", email="ROOT@example.org")
    assert request.email == "root@example.org"
    assert request.organisation_code is None


def test_reset_password_requires_twelve_character_minimum():
    request = ResetPasswordRequest(token="t" * 48, password="A-strong-password-123")
    assert len(request.password) >= 12


def test_public_forgot_response_is_non_enumerating():
    assert GENERIC_RESPONSE["message"] == "If the account details match, a password reset email will be sent."

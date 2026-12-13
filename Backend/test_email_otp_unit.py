"""Pure unit tests for keyed email OTP storage and comparison."""

from __future__ import annotations

import pytest

from email_otp import make_otp_hash, verify_otp_hash


# Check that the OTP is stored as a hash and matches only the correct organisation and user.
def test_email_otp_is_keyed_and_verifies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EMAIL_OTP_SECRET", "unit-test-secret-value-that-is-long-enough-32")
    digest = make_otp_hash("org-1", "user-1", "123456")
    assert digest != "123456"
    assert len(digest) == 64
    assert verify_otp_hash("org-1", "user-1", "123456", digest)
    assert not verify_otp_hash("org-1", "user-1", "123457", digest)
    assert not verify_otp_hash("org-2", "user-1", "123456", digest)


def test_email_otp_requires_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EMAIL_OTP_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="EMAIL_OTP_SECRET"):
        make_otp_hash("org-1", "user-1", "123456")

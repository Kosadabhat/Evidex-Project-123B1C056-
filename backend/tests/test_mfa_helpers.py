import pyotp

from app.utils.mfa_utils import (
    build_provisioning_uri,
    generate_mfa_secret,
    verify_totp_code,
)


def test_generate_secret_has_expected_length():
    secret = generate_mfa_secret()
    assert len(secret) >= 32


def test_provisioning_uri_contains_otpauth_prefix():
    secret = generate_mfa_secret()
    uri = build_provisioning_uri(secret=secret, username="test-user", issuer="EVIDEX")

    assert uri.startswith("otpauth://totp/")
    assert "issuer=EVIDEX" in uri


def test_verify_totp_code_accepts_current_code():
    secret = generate_mfa_secret()
    current_code = pyotp.TOTP(secret).now()

    assert verify_totp_code(secret, current_code) is True

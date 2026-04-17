"""Pure TOTP MFA utilities (no database dependencies)."""

import pyotp


def generate_mfa_secret() -> str:
    """Generate a new base32 secret for TOTP."""
    return pyotp.random_base32()


def build_provisioning_uri(secret: str, username: str, issuer: str = "EVIDEX") -> str:
    """Build otpauth URI for authenticator apps."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def verify_totp_code(secret: str, code: str, valid_window: int = 1) -> bool:
    """Verify TOTP code with a small clock-skew tolerance."""
    return pyotp.TOTP(secret).verify(code, valid_window=valid_window)

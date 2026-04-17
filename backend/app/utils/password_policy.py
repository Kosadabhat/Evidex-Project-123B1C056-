"""Password policy validation helpers."""

import re
from typing import Optional


MIN_PASSWORD_LENGTH = 12
BREACHED_PASSWORD_DENYLIST = {
    "password",
    "password123",
    "password123!",
    "qwerty",
    "qwerty123",
    "letmein",
    "welcome123",
    "admin123",
    "changeme",
    "12345678",
}


def password_policy_error(password: str, username: Optional[str] = None, email: Optional[str] = None) -> Optional[str]:
    """Return error message if password violates policy, else None."""

    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters long"

    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter"

    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter"

    if not re.search(r"\d", password):
        return "Password must include at least one digit"

    if not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include at least one special character"

    if password.lower() in BREACHED_PASSWORD_DENYLIST:
        return "Password is too common or has appeared in known breaches"

    if username and username.strip() and username.strip().lower() in password.lower():
        return "Password cannot contain your username"

    if email and "@" in email:
        email_local = email.split("@", 1)[0].strip().lower()
        if email_local and email_local in password.lower():
            return "Password cannot contain your email name"

    return None

from app.utils.password_policy import password_policy_error


def test_password_policy_rejects_short_password():
    error = password_policy_error("Ab1!short")
    assert error == "Password must be at least 12 characters long"


def test_password_policy_rejects_missing_special_character():
    error = password_policy_error("Abcdefgh1234")
    assert error == "Password must include at least one special character"


def test_password_policy_accepts_strong_password():
    error = password_policy_error("StrongPass!123")
    assert error is None


def test_password_policy_rejects_breached_passwords():
    error = password_policy_error("Password123!")
    assert error == "Password is too common or has appeared in known breaches"


def test_password_policy_rejects_username_in_password():
    error = password_policy_error("AliceSecure!123", username="alice")
    assert error == "Password cannot contain your username"

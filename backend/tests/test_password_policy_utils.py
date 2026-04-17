from app.utils.password_policy import password_policy_error


def test_password_policy_requires_uppercase():
    error = password_policy_error("lowercase!1234")
    assert error == "Password must include at least one uppercase letter"


def test_password_policy_requires_digit():
    error = password_policy_error("NoDigits!Pass")
    assert error == "Password must include at least one digit"


def test_password_policy_rejects_email_name_in_password():
    error = password_policy_error("forensics.team!Secure9", email="forensics.team@example.com")
    assert error == "Password cannot contain your email name"

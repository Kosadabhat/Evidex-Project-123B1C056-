import pytest

try:
    from app.core.security import create_access_token, create_refresh_token, decode_access_token
except AssertionError as exc:
    pytest.skip(
        f"Skipping refresh-token helper tests due to local SQLAlchemy/Python runtime incompatibility: {exc}",
        allow_module_level=True,
    )


def test_access_token_contains_access_type_claim():
    token = create_access_token({"sub": "user-1", "role": "admin"})
    payload = decode_access_token(token)

    assert payload["sub"] == "user-1"
    assert payload["role"] == "admin"
    assert payload["typ"] == "access"


def test_refresh_token_contains_refresh_type_claim():
    token = create_refresh_token({"sub": "user-1", "role": "admin"})
    payload = decode_access_token(token)

    assert payload["sub"] == "user-1"
    assert payload["role"] == "admin"
    assert payload["typ"] == "refresh"

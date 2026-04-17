import base64

import pytest

from app.services.crypto import generate_encryption_key
from app.utils.key_wrap import wrap_data_key, unwrap_data_key


def test_wrap_and_unwrap_data_key_roundtrip():
    wrapping_key = generate_encryption_key()
    data_key = generate_encryption_key()

    wrapped = wrap_data_key(data_key, wrapping_key)
    unwrapped = unwrap_data_key(wrapped, wrapping_key)

    assert unwrapped == data_key


def test_unwrap_rejects_invalid_header():
    wrapping_key = generate_encryption_key()
    invalid_payload = base64.b64encode(b"BAD0" + b"invalid").decode("ascii")

    with pytest.raises(ValueError):
        unwrap_data_key(invalid_payload, wrapping_key)

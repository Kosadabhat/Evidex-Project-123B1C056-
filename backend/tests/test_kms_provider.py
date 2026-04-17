from app.services.crypto import generate_encryption_key
from app.services.kms import LocalKMSProvider


def test_local_kms_provider_wrap_unwrap_roundtrip():
    wrapping_key = generate_encryption_key()
    data_key = generate_encryption_key()

    provider = LocalKMSProvider(
        provider_name="local",
        key_id="test-key-id",
        wrapping_key=wrapping_key,
    )

    wrapped = provider.wrap_data_key(data_key)
    unwrapped = provider.unwrap_data_key(wrapped)

    assert unwrapped == data_key

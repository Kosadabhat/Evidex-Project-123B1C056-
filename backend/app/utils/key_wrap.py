"""Pure envelope key wrapping helpers (no database dependencies)."""

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_WRAP_HEADER_V1 = b"EVK1"
KEY_WRAP_NONCE_SIZE = 12


def _validate_key_size(key: bytes, field_name: str) -> None:
    if len(key) != 32:
        raise ValueError(f"{field_name} must be exactly 32 bytes")


def wrap_data_key(data_key: bytes, wrapping_key: bytes) -> str:
    """Wrap a per-evidence data key using AES-256-GCM and return base64 payload."""

    _validate_key_size(data_key, "data_key")
    _validate_key_size(wrapping_key, "wrapping_key")

    nonce = os.urandom(KEY_WRAP_NONCE_SIZE)
    ciphertext = AESGCM(wrapping_key).encrypt(nonce, data_key, None)
    wrapped_payload = KEY_WRAP_HEADER_V1 + nonce + ciphertext
    return base64.b64encode(wrapped_payload).decode("ascii")


def unwrap_data_key(wrapped_data_key: str, wrapping_key: bytes) -> bytes:
    """Unwrap base64 payload back to the original per-evidence data key."""

    _validate_key_size(wrapping_key, "wrapping_key")

    raw_payload = base64.b64decode(wrapped_data_key)
    if not raw_payload.startswith(KEY_WRAP_HEADER_V1):
        raise ValueError("Unsupported wrapped key payload header")

    nonce_start = len(KEY_WRAP_HEADER_V1)
    nonce_end = nonce_start + KEY_WRAP_NONCE_SIZE
    nonce = raw_payload[nonce_start:nonce_end]
    ciphertext = raw_payload[nonce_end:]

    data_key = AESGCM(wrapping_key).decrypt(nonce, ciphertext, None)
    _validate_key_size(data_key, "unwrapped data_key")
    return data_key

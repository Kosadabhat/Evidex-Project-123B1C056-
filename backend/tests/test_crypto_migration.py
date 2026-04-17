from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os

from app.services.crypto import (
    ENCRYPTION_HEADER_V2,
    decrypt_file,
    encrypt_file,
    generate_encryption_key,
)


def _legacy_encrypt_cbc(file_data: bytes, key: bytes) -> bytes:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(file_data) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    return iv + ciphertext


def test_encrypt_file_uses_v2_header():
    key = generate_encryption_key()
    encrypted = encrypt_file(b"evidex data", key)

    assert encrypted.startswith(ENCRYPTION_HEADER_V2)


def test_decrypt_file_supports_legacy_cbc_payloads():
    key = generate_encryption_key()
    plaintext = b"legacy evidence payload"
    legacy_payload = _legacy_encrypt_cbc(plaintext, key)

    decrypted = decrypt_file(legacy_payload, key)

    assert decrypted == plaintext

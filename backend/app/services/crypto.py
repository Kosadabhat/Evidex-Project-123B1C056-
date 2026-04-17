"""Cryptographic services for evidence integrity and confidentiality"""
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

ENCRYPTION_HEADER_V2 = b"EVX2"
GCM_NONCE_SIZE = 12


def _validate_aes256_key(key: bytes) -> None:
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")


def compute_hash(file_data: bytes, algorithm: str) -> str:
    """Compute file hash using the requested hashlib algorithm."""
    try:
        hash_obj = hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}") from exc

    hash_obj.update(file_data)
    return hash_obj.hexdigest()


def compute_hash_for_algorithm_id(file_data: bytes, algorithm_id: str) -> str:
    """Compute file hash for a configured security algorithm identifier."""
    from app.core.config import security_config

    algorithm_config = security_config.SUPPORTED_HASH_ALGORITHMS.get(algorithm_id)
    if not algorithm_config:
        raise ValueError(f"Unknown hash algorithm identifier: {algorithm_id}")

    return compute_hash(file_data, algorithm_config["algorithm"])


def compute_sha256(file_data: bytes) -> str:
    """Compute SHA-256 hash of file content"""
    return compute_hash(file_data, "sha256")

def generate_encryption_key() -> bytes:
    """Generate a random 256-bit AES key"""
    return os.urandom(32)  # 256 bits

def encrypt_file(file_data: bytes, key: bytes) -> bytes:
    """Encrypt file data using versioned AES-256-GCM payload format."""
    _validate_aes256_key(key)
    nonce = os.urandom(GCM_NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, file_data, None)
    return ENCRYPTION_HEADER_V2 + nonce + ciphertext


def _decrypt_legacy_cbc(encrypted_data: bytes, key: bytes) -> bytes:
    """Decrypt legacy AES-CBC payloads for backward compatibility."""
    iv = encrypted_data[:16]
    ciphertext = encrypted_data[16:]

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()

    return data

def decrypt_file(encrypted_data: bytes, key: bytes) -> bytes:
    """Decrypt versioned AES-GCM payloads and legacy AES-CBC payloads."""
    _validate_aes256_key(key)

    if encrypted_data.startswith(ENCRYPTION_HEADER_V2):
        nonce_start = len(ENCRYPTION_HEADER_V2)
        nonce_end = nonce_start + GCM_NONCE_SIZE
        nonce = encrypted_data[nonce_start:nonce_end]
        ciphertext = encrypted_data[nonce_end:]
        return AESGCM(key).decrypt(nonce, ciphertext, None)

    return _decrypt_legacy_cbc(encrypted_data, key)
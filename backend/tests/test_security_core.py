from app.services.crypto import (
    compute_sha256,
    decrypt_file,
    encrypt_file,
    generate_encryption_key,
)


def test_sha256_hash_is_stable_for_same_input():
    payload = b"evidex-test-payload"
    digest_1 = compute_sha256(payload)
    digest_2 = compute_sha256(payload)

    assert digest_1 == digest_2
    assert len(digest_1) == 64


def test_encrypt_decrypt_roundtrip_restores_original_bytes():
    original_payload = b"chain-of-custody data" * 4
    key = generate_encryption_key()
    encrypted = encrypt_file(original_payload, key)
    decrypted = decrypt_file(encrypted, key)

    assert encrypted != original_payload
    assert decrypted == original_payload

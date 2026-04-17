from app.services.custody_signing import get_public_key_b64, sign_payload
from app.utils.signed_export import verify_signed_custody_export_payload


def test_signed_custody_export_verification_valid_bundle():
    payload = {
        "sample": "report",
        "timeline": [{"action": "UPLOAD", "hash": "abc"}],
    }
    signature = sign_payload(payload)
    bundle = {
        "payload": payload,
        "payload_signature": signature,
        "public_key": get_public_key_b64(),
    }

    assert verify_signed_custody_export_payload(bundle)


def test_signed_custody_export_verification_fails_for_tampered_payload():
    payload = {
        "sample": "report",
        "timeline": [{"action": "UPLOAD", "hash": "abc"}],
    }
    signature = sign_payload(payload)
    bundle = {
        "payload": {
            "sample": "report",
            "timeline": [{"action": "UPLOAD", "hash": "tampered"}],
        },
        "payload_signature": signature,
        "public_key": get_public_key_b64(),
    }

    assert not verify_signed_custody_export_payload(bundle)

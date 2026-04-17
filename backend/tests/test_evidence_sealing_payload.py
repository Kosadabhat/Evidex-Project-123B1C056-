from datetime import datetime, timezone
from uuid import uuid4

from app.services.custody_signing import sign_payload, verify_payload_signature, get_public_key_b64


def test_evidence_signature_payload_roundtrip_verifies():
    payload = {
        "evidence_id": str(uuid4()),
        "filename": "capture.pcap",
        "file_type": "application/octet-stream",
        "file_size": 2048,
        "sha256_hash": "b" * 64,
        "uploaded_by": str(uuid4()),
        "created_at": datetime(2026, 1, 2, tzinfo=timezone.utc).isoformat(),
    }
    signature = sign_payload(payload)

    assert verify_payload_signature(payload, signature, get_public_key_b64())

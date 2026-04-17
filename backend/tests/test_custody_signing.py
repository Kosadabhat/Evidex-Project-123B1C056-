from datetime import datetime, timezone
from uuid import uuid4

from app.services.custody_signing import sign_custody_event, verify_custody_event_signature


def test_custody_event_signature_verification_success():
    evidence_id = uuid4()
    user_id = uuid4()
    timestamp = datetime.now(timezone.utc)
    signature = sign_custody_event(None, evidence_id, "UPLOAD", user_id, timestamp, "abc123")

    assert verify_custody_event_signature(None, evidence_id, "UPLOAD", user_id, timestamp, "abc123", signature)


def test_custody_event_signature_verification_fails_on_tamper():
    evidence_id = uuid4()
    user_id = uuid4()
    timestamp = datetime.now(timezone.utc)
    signature = sign_custody_event(None, evidence_id, "UPLOAD", user_id, timestamp, "abc123")

    assert not verify_custody_event_signature(None, evidence_id, "UPLOAD", user_id, timestamp, "tampered", signature)

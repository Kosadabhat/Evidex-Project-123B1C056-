from datetime import datetime
from uuid import uuid4

from app.schemas.evidence import EvidenceSignatureVerificationResponse, EvidenceSealResponse


def test_evidence_signature_verification_response_schema():
    payload = EvidenceSignatureVerificationResponse(
        evidence_id=uuid4(),
        signature_present=True,
        signature_valid=True,
        signature_key_id="evidex-custody-signing-v1",
        signed_at=datetime(2026, 1, 1, 10, 0, 0),
        sealed=True,
        sealed_at=datetime(2026, 1, 1, 11, 0, 0),
        sealed_by=uuid4(),
        required_signatures=2,
        total_signatures=2,
        total_valid_signatures=2,
        approvals=[],
        verified_at=datetime(2026, 1, 1, 12, 0, 0),
        verification_reason="Signature valid",
    )

    assert payload.signature_present is True
    assert payload.signature_valid is True


def test_evidence_seal_response_schema():
    payload = EvidenceSealResponse(
        evidence_id=uuid4(),
        status="SEALED",
        sealed=True,
        sealed_at=datetime(2026, 1, 1, 11, 0, 0),
        sealed_by=uuid4(),
        signature_key_id="evidex-custody-signing-v1",
        signature_valid=True,
        integrity_status="VALID",
        required_signatures=2,
        total_valid_signatures=2,
        approvals=[],
        message="Evidence sealed successfully",
    )

    assert payload.status == "SEALED"
    assert payload.integrity_status == "VALID"

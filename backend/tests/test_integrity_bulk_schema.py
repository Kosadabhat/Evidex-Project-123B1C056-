import pytest
from pydantic import ValidationError

from app.schemas.evidence import BulkIntegrityVerifyRequest


def test_bulk_integrity_verify_request_default_profile():
    payload = BulkIntegrityVerifyRequest()
    assert payload.profile == "STANDARD"


def test_bulk_integrity_verify_request_accepts_strict_profile():
    payload = BulkIntegrityVerifyRequest(profile="FORENSIC_STRICT", max_items=50)
    assert payload.profile == "FORENSIC_STRICT"
    assert payload.max_items == 50


def test_bulk_integrity_verify_request_rejects_invalid_profile():
    with pytest.raises(ValidationError):
        BulkIntegrityVerifyRequest(profile="UNKNOWN_PROFILE")

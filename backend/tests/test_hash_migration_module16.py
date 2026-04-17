from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.schemas.evidence import IntegrityVerificationResponse
from app.schemas.zero_trust import HashMigrationBackfillRequest, HashMigrationStatusResponse
from app.services.crypto import compute_hash_for_algorithm_id


def test_hash_migration_backfill_request_rejects_out_of_range_limit():
    with pytest.raises(ValidationError):
        HashMigrationBackfillRequest(limit=0)

    with pytest.raises(ValidationError):
        HashMigrationBackfillRequest(limit=2001)


def test_hash_migration_status_response_schema():
    payload = HashMigrationStatusResponse(
        enabled=True,
        current_algorithm="sha256_v1",
        migration_algorithm="sha512_v2",
        total_evidence=10,
        migrated_evidence=4,
        pending_evidence=6,
        coverage_percent=40.0,
        supported_algorithms=["sha256_v1", "sha512_v2", "sha3_256_v3"],
    )

    assert payload.enabled is True
    assert payload.migration_algorithm == "sha512_v2"


def test_integrity_verification_response_supports_dual_hash_fields():
    payload = IntegrityVerificationResponse(
        evidence_id="abc-123",
        original_hash="a" * 64,
        computed_hash="a" * 64,
        integrity_status="VALID",
        verification_timestamp=datetime.now(timezone.utc),
        file_size=512,
        primary_algorithm="sha256_v1",
        secondary_algorithm="sha512_v2",
        secondary_original_hash="b" * 128,
        secondary_computed_hash="b" * 128,
        secondary_status="VALID",
        dual_hash_enabled=True,
    )

    assert payload.dual_hash_enabled is True
    assert payload.secondary_status == "VALID"


def test_compute_hash_for_algorithm_id_supports_sha512_digest_length():
    digest = compute_hash_for_algorithm_id(b"evidex", "sha512_v2")
    assert len(digest) == 128


def test_compute_hash_for_algorithm_id_rejects_unknown_algorithm():
    with pytest.raises(ValueError):
        compute_hash_for_algorithm_id(b"evidex", "unknown_algo")

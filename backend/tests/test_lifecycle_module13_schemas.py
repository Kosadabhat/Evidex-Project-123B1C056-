from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.lifecycle import (
    DeletionApprovalRequest,
    DeletionApprovalStatusResponse,
    KeyDestructionProofResponse,
    LifecycleStatusResponse,
    RetentionEnforcementResponse,
)


def test_deletion_approval_request_rejects_reason_longer_than_500_chars():
    with pytest.raises(ValidationError):
        DeletionApprovalRequest(reason="x" * 501)


def test_lifecycle_status_response_supports_approval_counters():
    payload = LifecycleStatusResponse(
        evidence_id=uuid4(),
        status="DELETED",
        status_updated_at=datetime.now(timezone.utc),
        message="deleted",
        approvals_required=2,
        approvals_collected=2,
    )

    assert payload.approvals_required == 2
    assert payload.approvals_collected == 2


def test_retention_enforcement_response_tracks_due_and_archived_lists():
    due_id = uuid4()
    archived_id = uuid4()

    response = RetentionEnforcementResponse(
        run_id=uuid4(),
        dry_run=False,
        total_due=2,
        archived_count=1,
        skipped_count=1,
        due_evidence_ids=[due_id, archived_id],
        archived_evidence_ids=[archived_id],
        executed_at=datetime.now(timezone.utc),
    )

    assert response.total_due == 2
    assert response.archived_count == 1
    assert response.archived_evidence_ids == [archived_id]


def test_deletion_status_and_key_proof_responses_shape_is_valid():
    evidence_id = uuid4()
    admin_id = uuid4()
    approved_by = [uuid4(), uuid4()]

    status_payload = DeletionApprovalStatusResponse(
        evidence_id=evidence_id,
        status="ARCHIVED",
        approvals_required=2,
        approvals_collected=2,
        approved_by_ids=approved_by,
        deletion_ready=True,
    )

    proof_payload = KeyDestructionProofResponse(
        evidence_id=evidence_id,
        destroyed_by=admin_id,
        destroyed_at=datetime.now(timezone.utc),
        proof_hash="a" * 64,
        wrapping_key_id="kms-key-1",
        key_version=3,
        details="Wrapped key record destroyed",
    )

    assert status_payload.deletion_ready is True
    assert len(status_payload.approved_by_ids) == 2
    assert proof_payload.key_version == 3
    assert proof_payload.wrapping_key_id == "kms-key-1"

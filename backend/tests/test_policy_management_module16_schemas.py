from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.zero_trust import (
    PolicyApprovalResponse,
    PolicyChangeRequestCreate,
    PolicyChangeRequestResponse,
    PolicyVersionResponse,
    SecurityPolicySnapshotResponse,
)


def test_policy_change_request_create_requires_reason_length():
    with pytest.raises(ValidationError):
        PolicyChangeRequestCreate(
            updates={'default_days': 1800},
            reason='short',
        )


def test_policy_snapshot_response_accepts_retention_payload():
    payload = SecurityPolicySnapshotResponse(
        policy_name='RETENTION_POLICY',
        active_version=3,
        source='persisted',
        payload={
            'default_days': 2555,
            'min_days': 365,
            'max_days': 3650,
            'archive_grace_days': 0,
            'enforcement_batch_size': 500,
            'deletion_min_approvals': 2,
        },
        approved_at=datetime.now(timezone.utc),
        approved_by=uuid4(),
    )

    assert payload.active_version == 3
    assert payload.payload['default_days'] == 2555


def test_policy_approval_response_contains_request_and_version_payloads():
    request_id = uuid4()
    reviewer_id = uuid4()

    request_record = PolicyChangeRequestResponse(
        id=request_id,
        policy_name='ALERTING_POLICY',
        proposed_payload={
            'brute_force_threshold': 6,
            'brute_force_window_minutes': 12,
            'mass_access_threshold': 18,
            'mass_access_window_minutes': 5,
        },
        reason='Tune noisy brute-force threshold after auth rollout.',
        status='APPROVED',
        requested_by=uuid4(),
        requested_at=datetime.now(timezone.utc),
        reviewed_by=reviewer_id,
        reviewed_at=datetime.now(timezone.utc),
        review_note='Approved after ops review',
    )

    version_record = PolicyVersionResponse(
        id=uuid4(),
        policy_name='ALERTING_POLICY',
        version_number=2,
        payload=request_record.proposed_payload,
        change_request_id=request_id,
        approved_by=reviewer_id,
        approved_at=datetime.now(timezone.utc),
        approval_note='Approved after ops review',
    )

    response = PolicyApprovalResponse(
        request=request_record,
        version=version_record,
        applied_payload=request_record.proposed_payload,
    )

    assert response.version.version_number == 2
    assert response.request.status == 'APPROVED'

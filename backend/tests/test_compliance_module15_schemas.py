from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.compliance import (
    ComplianceAuditPackageResponse,
    ComplianceControlCreateRequest,
    ComplianceControlResponse,
    ComplianceGapItem,
    ComplianceMappingCreateRequest,
    CompliancePostureResponse,
)


def test_control_create_request_rejects_short_control_id():
    with pytest.raises(ValidationError):
        ComplianceControlCreateRequest(
            standard='ISO27001',
            control_id='A',
            title='Access control policy',
            owner_role='compliance_officer',
            status='PARTIAL',
            evidence_required=True,
        )


def test_mapping_create_request_allows_evidence_or_case_or_report_reference():
    payload = ComplianceMappingCreateRequest(
        control_uuid=uuid4(),
        evidence_id=uuid4(),
        mapping_status='VERIFIED',
        notes='Validated against signed custody timeline',
    )

    assert payload.mapping_status == 'VERIFIED'
    assert payload.evidence_id is not None


def test_posture_response_shape_with_gap_items():
    control_uuid = uuid4()
    posture = CompliancePostureResponse(
        generated_at=datetime.now(timezone.utc),
        standard_filter='ISO27001',
        total_controls=4,
        implemented_controls=3,
        partial_controls=1,
        not_implemented_controls=0,
        total_mappings=7,
        coverage_percentage=75.0,
        open_gaps=[
            ComplianceGapItem(
                control_uuid=control_uuid,
                control_id='ISO27001-A.9.2',
                standard='ISO27001',
                title='User access provisioning',
                status='PARTIAL',
                mapping_count=0,
            )
        ],
    )

    assert posture.coverage_percentage == 75.0
    assert len(posture.open_gaps) == 1
    assert posture.open_gaps[0].control_uuid == control_uuid


def test_audit_package_response_embeds_controls_and_posture():
    generated_at = datetime.now(timezone.utc)
    control_id = uuid4()

    control = ComplianceControlResponse(
        id=control_id,
        standard='NIST80053',
        control_id='NIST-AU-3',
        title='Content of audit records',
        description='Records capture event details and actor identity',
        owner_role='auditor',
        status='IMPLEMENTED',
        evidence_required=True,
        created_at=generated_at,
        updated_at=generated_at,
    )

    posture = CompliancePostureResponse(
        generated_at=generated_at,
        standard_filter=None,
        total_controls=1,
        implemented_controls=1,
        partial_controls=0,
        not_implemented_controls=0,
        total_mappings=3,
        coverage_percentage=100.0,
        open_gaps=[],
    )

    package = ComplianceAuditPackageResponse(
        generated_at=generated_at,
        standard_filter=None,
        controls_in_scope=1,
        mappings_in_scope=3,
        linked_evidence_count=2,
        linked_case_count=1,
        open_gap_count=0,
        recent_report_events=[
            {
                'action': 'REPORT_GENERATED',
                'timestamp': generated_at,
                'resource_type': 'REPORT',
                'resource_id': str(uuid4()),
                'user_id': str(uuid4()),
            }
        ],
        controls=[control],
        posture=posture,
    )

    assert package.controls_in_scope == 1
    assert package.posture.coverage_percentage == 100.0
    assert package.controls[0].control_id == 'NIST-AU-3'

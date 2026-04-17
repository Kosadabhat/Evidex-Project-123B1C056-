from datetime import datetime
from uuid import uuid4

from app.schemas.compliance import (
    ComplianceAuditPackageResponse,
    ComplianceControlResponse,
    ComplianceGapItem,
    ComplianceMappingResponse,
    CompliancePostureResponse,
)
from app.schemas.zero_trust import (
    HashMigrationBackfillResponse,
    HashMigrationStatusResponse,
    PolicyApprovalResponse,
    PolicyChangeRequestResponse,
    PolicyVersionResponse,
    RiskPolicyResponse,
    RiskScoreExplanation,
    SecurityPolicySnapshotResponse,
)


def _is_iso_like(value: str) -> bool:
    try:
        datetime.fromisoformat(value)
        return True
    except ValueError:
        return False


def test_compliance_control_and_mapping_payload_shapes_match_frontend_expectations() -> None:
    control_payload = ComplianceControlResponse(
        id=uuid4(),
        standard="ISO27001",
        control_id="ISO27001-A.12.4",
        title="Logging and monitoring",
        description="Tamper-evident logs maintained",
        owner_role="auditor",
        status="IMPLEMENTED",
        evidence_required=True,
        created_at=datetime(2026, 4, 14, 9, 0, 0),
        updated_at=datetime(2026, 4, 14, 9, 30, 0),
    ).model_dump(mode="json")

    assert set(control_payload.keys()) == {
        "id",
        "standard",
        "control_id",
        "title",
        "description",
        "owner_role",
        "status",
        "evidence_required",
        "created_at",
        "updated_at",
    }
    assert control_payload["status"] in {"IMPLEMENTED", "PARTIAL", "NOT_IMPLEMENTED"}
    assert isinstance(control_payload["evidence_required"], bool)
    assert _is_iso_like(control_payload["created_at"])
    assert _is_iso_like(control_payload["updated_at"])

    mapping_payload = ComplianceMappingResponse(
        id=uuid4(),
        control_uuid=uuid4(),
        evidence_id=uuid4(),
        case_id=None,
        report_type="INTEGRITY",
        report_reference="INT-20260414-001",
        mapping_status="VERIFIED",
        mapped_by=uuid4(),
        notes="Mapped during quarterly audit",
        created_at=datetime(2026, 4, 14, 10, 0, 0),
    ).model_dump(mode="json")

    assert set(mapping_payload.keys()) == {
        "id",
        "control_uuid",
        "evidence_id",
        "case_id",
        "report_type",
        "report_reference",
        "mapping_status",
        "mapped_by",
        "notes",
        "created_at",
    }
    assert mapping_payload["mapping_status"] in {"LINKED", "VERIFIED", "EXCEPTION"}
    assert _is_iso_like(mapping_payload["created_at"])


def test_compliance_posture_and_audit_package_payload_shapes_match_frontend_expectations() -> None:
    posture_payload = CompliancePostureResponse(
        generated_at=datetime(2026, 4, 14, 11, 0, 0),
        standard_filter="ISO27001",
        total_controls=10,
        implemented_controls=7,
        partial_controls=2,
        not_implemented_controls=1,
        total_mappings=18,
        coverage_percentage=70.0,
        open_gaps=[
            ComplianceGapItem(
                control_uuid=uuid4(),
                control_id="ISO27001-A.9.2",
                standard="ISO27001",
                title="User access provisioning",
                status="PARTIAL",
                mapping_count=0,
            )
        ],
    ).model_dump(mode="json")

    assert set(posture_payload.keys()) == {
        "generated_at",
        "standard_filter",
        "total_controls",
        "implemented_controls",
        "partial_controls",
        "not_implemented_controls",
        "total_mappings",
        "coverage_percentage",
        "open_gaps",
    }
    assert isinstance(posture_payload["open_gaps"], list)
    assert _is_iso_like(posture_payload["generated_at"])

    control = ComplianceControlResponse(
        id=uuid4(),
        standard="NIST80053",
        control_id="NIST-AU-3",
        title="Content of audit records",
        description="Records retain actor and event context",
        owner_role="auditor",
        status="IMPLEMENTED",
        evidence_required=True,
        created_at=datetime(2026, 4, 14, 11, 10, 0),
        updated_at=datetime(2026, 4, 14, 11, 10, 0),
    )

    posture = CompliancePostureResponse(
        generated_at=datetime(2026, 4, 14, 11, 15, 0),
        standard_filter=None,
        total_controls=1,
        implemented_controls=1,
        partial_controls=0,
        not_implemented_controls=0,
        total_mappings=3,
        coverage_percentage=100.0,
        open_gaps=[],
    )

    package_payload = ComplianceAuditPackageResponse(
        generated_at=datetime(2026, 4, 14, 11, 20, 0),
        standard_filter=None,
        controls_in_scope=1,
        mappings_in_scope=3,
        linked_evidence_count=2,
        linked_case_count=1,
        open_gap_count=0,
        recent_report_events=[
            {
                "action": "REPORT_GENERATED",
                "timestamp": datetime(2026, 4, 14, 11, 19, 0).isoformat(),
                "resource_type": "REPORT",
                "resource_id": str(uuid4()),
                "user_id": str(uuid4()),
            }
        ],
        controls=[control],
        posture=posture,
    ).model_dump(mode="json")

    assert set(package_payload.keys()) == {
        "generated_at",
        "standard_filter",
        "controls_in_scope",
        "mappings_in_scope",
        "linked_evidence_count",
        "linked_case_count",
        "open_gap_count",
        "recent_report_events",
        "controls",
        "posture",
    }
    assert isinstance(package_payload["controls"], list)
    assert isinstance(package_payload["recent_report_events"], list)
    assert _is_iso_like(package_payload["generated_at"])


def test_zero_trust_risk_and_policy_payload_shapes_match_frontend_expectations() -> None:
    risk_payload = RiskScoreExplanation(
        user_id=str(uuid4()),
        score=72.5,
        level="HIGH",
        last_updated=datetime(2026, 4, 14, 12, 0, 0).isoformat(),
        factors=["off_hours_activity", "failed_auth_spike"],
        explanation="Risk elevated due to behavior deviations",
        metrics={"failed_auths_24h": 6.0, "off_hours_actions_7d": 4.0},
        peer_context={"team_mean_score": 34.5},
        confidence_score=0.87,
        policy_snapshot={"high_threshold": 70.0},
    ).model_dump(mode="json")

    assert set(risk_payload.keys()) == {
        "user_id",
        "score",
        "level",
        "last_updated",
        "factors",
        "explanation",
        "metrics",
        "peer_context",
        "confidence_score",
        "policy_snapshot",
    }
    assert risk_payload["level"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert isinstance(risk_payload["factors"], list)

    risk_policy_payload = RiskPolicyResponse(
        policy={
            "low_threshold": 25.0,
            "medium_threshold": 50.0,
            "high_threshold": 75.0,
        },
        changed_keys=["high_threshold"],
    ).model_dump(mode="json")
    assert set(risk_policy_payload.keys()) == {"policy", "changed_keys"}
    assert isinstance(risk_policy_payload["policy"], dict)
    assert isinstance(risk_policy_payload["changed_keys"], list)

    snapshot_payload = SecurityPolicySnapshotResponse(
        policy_name="RETENTION_POLICY",
        active_version=3,
        source="persisted",
        payload={"default_days": 2555.0, "min_days": 365.0, "max_days": 3650.0},
        approved_at=datetime(2026, 4, 14, 12, 10, 0),
        approved_by=uuid4(),
    ).model_dump(mode="json")
    assert set(snapshot_payload.keys()) == {
        "policy_name",
        "active_version",
        "source",
        "payload",
        "approved_at",
        "approved_by",
    }
    assert snapshot_payload["source"] in {"defaults", "persisted"}
    assert _is_iso_like(snapshot_payload["approved_at"])


def test_zero_trust_policy_approval_and_hash_migration_payload_shapes_match_frontend_expectations() -> None:
    request = PolicyChangeRequestResponse(
        id=uuid4(),
        policy_name="ALERTING_POLICY",
        proposed_payload={"mass_access_threshold": 18.0},
        reason="Tune after investigation false positives",
        status="APPROVED",
        requested_by=uuid4(),
        requested_at=datetime(2026, 4, 14, 12, 20, 0),
        reviewed_by=uuid4(),
        reviewed_at=datetime(2026, 4, 14, 12, 25, 0),
        review_note="Approved",
    )

    version = PolicyVersionResponse(
        id=uuid4(),
        policy_name="ALERTING_POLICY",
        version_number=5,
        payload={"mass_access_threshold": 18.0},
        change_request_id=request.id,
        approved_by=request.reviewed_by,
        approved_at=datetime(2026, 4, 14, 12, 25, 0),
        approval_note="Approved",
    )

    approval_payload = PolicyApprovalResponse(
        request=request,
        version=version,
        applied_payload={"mass_access_threshold": 18.0},
    ).model_dump(mode="json")

    assert set(approval_payload.keys()) == {"request", "version", "applied_payload"}
    assert set(approval_payload["request"].keys()) == {
        "id",
        "policy_name",
        "proposed_payload",
        "reason",
        "status",
        "requested_by",
        "requested_at",
        "reviewed_by",
        "reviewed_at",
        "review_note",
    }
    assert set(approval_payload["version"].keys()) == {
        "id",
        "policy_name",
        "version_number",
        "payload",
        "change_request_id",
        "approved_by",
        "approved_at",
        "approval_note",
    }

    hash_status = HashMigrationStatusResponse(
        enabled=True,
        current_algorithm="sha256_v1",
        migration_algorithm="sha512_v2",
        total_evidence=100,
        migrated_evidence=64,
        pending_evidence=36,
        coverage_percent=64.0,
        supported_algorithms=["sha256_v1", "sha512_v2", "sha3_256_v3"],
    )
    hash_backfill_payload = HashMigrationBackfillResponse(
        processed=20,
        stored=20,
        failed=0,
        errors=[],
        status=hash_status,
    ).model_dump(mode="json")

    assert set(hash_backfill_payload.keys()) == {
        "processed",
        "stored",
        "failed",
        "errors",
        "status",
    }
    assert set(hash_backfill_payload["status"].keys()) == {
        "enabled",
        "current_algorithm",
        "migration_algorithm",
        "total_evidence",
        "migrated_evidence",
        "pending_evidence",
        "coverage_percent",
        "supported_algorithms",
    }
    assert isinstance(hash_backfill_payload["errors"], list)

from datetime import datetime, timezone
from uuid import uuid4

from app.schemas.incident import (
    IncidentAssignmentResponse,
    IncidentBundleResponse,
    IncidentDetailResponse,
    IncidentEventResponse,
    IncidentResponse,
)
from app.schemas.lifecycle import DeletionCertificate
from app.schemas.report import (
    ChainOfCustodyReport,
    CustodyEventReport,
    EvidenceMetadata,
    IntegrityCertificate,
    VerificationHistoryItem,
)


def _is_iso_like(value: str) -> bool:
    try:
        datetime.fromisoformat(value)
        return True
    except ValueError:
        return False


def _attach_report_signature_contract_fields(payload: dict) -> dict:
    """Mirror report signature metadata fields exposed by report endpoints."""

    payload["report_signature"] = "signed-payload"
    payload["signature_key_id"] = "evidex-custody-signing-v1"
    payload["public_key"] = "base64-public-key"
    payload["signed_at"] = datetime.now(timezone.utc).isoformat()
    return payload


def test_custody_report_payload_shape_matches_reports_page_expectations() -> None:
    report = ChainOfCustodyReport(
        report_generated_at=datetime(2026, 4, 14, 9, 0, 0),
        compliance_standards=["ISO/IEC 27037"],
        evidence=EvidenceMetadata(
            evidence_id=uuid4(),
            filename="capture.pcap",
            file_type="application/octet-stream",
            file_size=2048,
            sha256_hash="a" * 64,
            uploaded_by=uuid4(),
            created_at=datetime(2026, 4, 14, 8, 0, 0),
        ),
        custody_timeline=[
            CustodyEventReport(
                action="UPLOAD",
                performed_by=uuid4(),
                timestamp=datetime(2026, 4, 14, 8, 1, 0),
                curr_hash="b" * 64,
                signature="sig",
                signature_key_id="evidex-custody-signing-v1",
            )
        ],
        custody_chain_valid=True,
        evidence_signature_valid=True,
        evidence_sealed=False,
        evidence_sealed_at=None,
        verification_history=[
            VerificationHistoryItem(
                verification_timestamp=datetime(2026, 4, 14, 8, 30, 0),
                integrity_status="VALID",
                verified_by=uuid4(),
            )
        ],
    ).model_dump(mode="json")

    payload = _attach_report_signature_contract_fields(report)

    assert payload["custody_chain_valid"] is True
    assert set(payload["evidence"].keys()) == {
        "evidence_id",
        "filename",
        "file_type",
        "file_size",
        "sha256_hash",
        "uploaded_by",
        "created_at",
    }
    assert set(payload["custody_timeline"][0].keys()) >= {
        "action",
        "performed_by",
        "timestamp",
        "curr_hash",
    }
    assert set(payload["verification_history"][0].keys()) == {
        "verification_timestamp",
        "integrity_status",
        "verified_by",
    }
    for key in ("report_signature", "signature_key_id", "public_key", "signed_at"):
        assert key in payload
        assert isinstance(payload[key], str)


def test_integrity_and_deletion_report_payload_shapes_match_reports_page_expectations() -> None:
    integrity_payload = IntegrityCertificate(
        certificate_generated_at=datetime(2026, 4, 14, 10, 0, 0),
        compliance_standards=["NIST SP 800-86"],
        evidence_id=uuid4(),
        filename="capture.pcap",
        original_sha256_hash="c" * 64,
        last_verification_timestamp=datetime(2026, 4, 14, 9, 45, 0),
        integrity_status="VALID",
        verifier_id=uuid4(),
        verifier_role="AUDITOR",
        statement="Integrity verified",
    ).model_dump(mode="json")
    integrity_payload = _attach_report_signature_contract_fields(integrity_payload)

    assert set(integrity_payload.keys()) >= {
        "certificate_generated_at",
        "compliance_standards",
        "evidence_id",
        "filename",
        "original_sha256_hash",
        "integrity_status",
        "statement",
        "report_signature",
        "signature_key_id",
        "public_key",
        "signed_at",
    }
    assert integrity_payload["integrity_status"] in {"VALID", "COMPROMISED", "NOT_VERIFIED"}

    deletion_payload = DeletionCertificate(
        certificate_generated_at=datetime(2026, 4, 14, 10, 30, 0),
        compliance_standards=["GDPR Article 17"],
        evidence_id=uuid4(),
        filename="capture.pcap",
        original_sha256_hash="d" * 64,
        deletion_timestamp=datetime(2026, 4, 14, 10, 15, 0),
        deleted_by=uuid4(),
        deleter_role="ADMIN",
        deletion_reason="Retention expired",
        legal_hold_compliant=True,
        statement="Deleted irreversibly",
    ).model_dump(mode="json")
    deletion_payload = _attach_report_signature_contract_fields(deletion_payload)

    assert set(deletion_payload.keys()) >= {
        "certificate_generated_at",
        "evidence_id",
        "filename",
        "deletion_timestamp",
        "deleted_by",
        "deleter_role",
        "deletion_reason",
        "legal_hold_compliant",
        "statement",
        "report_signature",
        "signature_key_id",
        "public_key",
        "signed_at",
    }
    assert isinstance(deletion_payload["legal_hold_compliant"], bool)


def test_incident_payload_shapes_match_incidents_page_expectations() -> None:
    incident = IncidentResponse(
        id=uuid4(),
        incident_reference="INC-20260414-ABCD1234",
        title="Mass export anomaly",
        description="Large volume export detected",
        severity="HIGH",
        status="OPEN",
        source_alert_id=uuid4(),
        created_by=uuid4(),
        assigned_to=None,
        auto_generated=True,
        created_at=datetime(2026, 4, 14, 7, 0, 0),
        updated_at=datetime(2026, 4, 14, 7, 30, 0),
        closed_at=None,
        closed_by=None,
    )

    event = IncidentEventResponse(
        id=uuid4(),
        incident_id=incident.id,
        event_type="NOTE",
        actor_id=uuid4(),
        notes="Initial triage completed",
        signature="sig",
        signature_key_id="evidex-custody-signing-v1",
        created_at=datetime(2026, 4, 14, 7, 10, 0),
    )

    assignment = IncidentAssignmentResponse(
        id=uuid4(),
        incident_id=incident.id,
        assigned_to=uuid4(),
        assigned_by=uuid4(),
        assigned_at=datetime(2026, 4, 14, 7, 20, 0),
        notes="Assigned to responder",
    )

    detail_payload = IncidentDetailResponse(
        incident=incident,
        events=[event],
        assignments=[assignment],
    ).model_dump(mode="json")

    assert set(detail_payload.keys()) == {"incident", "events", "assignments"}
    assert set(detail_payload["incident"].keys()) == {
        "id",
        "incident_reference",
        "title",
        "description",
        "severity",
        "status",
        "source_alert_id",
        "created_by",
        "assigned_to",
        "auto_generated",
        "created_at",
        "updated_at",
        "closed_at",
        "closed_by",
    }
    assert detail_payload["incident"]["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert detail_payload["incident"]["status"] in {"OPEN", "TRIAGED", "INVESTIGATING", "CONTAINED", "CLOSED"}
    assert _is_iso_like(detail_payload["incident"]["created_at"])
    assert _is_iso_like(detail_payload["events"][0]["created_at"])
    assert _is_iso_like(detail_payload["assignments"][0]["assigned_at"])


def test_incident_bundle_payload_shape_matches_incidents_page_expectations() -> None:
    incident = IncidentResponse(
        id=uuid4(),
        incident_reference="INC-20260414-ZYXW9876",
        title="Credential abuse",
        description="Suspicious login and access pattern",
        severity="CRITICAL",
        status="INVESTIGATING",
        source_alert_id=uuid4(),
        created_by=uuid4(),
        assigned_to=uuid4(),
        auto_generated=False,
        created_at=datetime(2026, 4, 14, 6, 0, 0),
        updated_at=datetime(2026, 4, 14, 6, 40, 0),
        closed_at=None,
        closed_by=None,
    )

    event = IncidentEventResponse(
        id=uuid4(),
        incident_id=incident.id,
        event_type="STATUS_UPDATED",
        actor_id=uuid4(),
        notes="Escalated to investigation",
        signature="sig",
        signature_key_id="evidex-custody-signing-v1",
        created_at=datetime(2026, 4, 14, 6, 35, 0),
    )

    payload = IncidentBundleResponse(
        incident=incident,
        linked_alert_ids=[uuid4()],
        related_evidence_ids=[uuid4(), uuid4()],
        related_case_ids=[uuid4()],
        timeline=[event],
        generated_at=datetime(2026, 4, 14, 7, 0, 0),
    ).model_dump(mode="json")

    assert set(payload.keys()) == {
        "incident",
        "linked_alert_ids",
        "related_evidence_ids",
        "related_case_ids",
        "timeline",
        "generated_at",
    }
    assert isinstance(payload["linked_alert_ids"], list)
    assert isinstance(payload["related_evidence_ids"], list)
    assert isinstance(payload["related_case_ids"], list)
    assert isinstance(payload["timeline"], list)
    assert _is_iso_like(payload["generated_at"])

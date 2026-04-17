from datetime import datetime
from uuid import uuid4

from app.schemas.alert import AlertRuleResponse, SecurityAlertIncidentLinkResponse, SecurityAlertResponse
from app.schemas.case import CaseNoteResponse, CaseResponse


def _is_iso_like(value: str) -> bool:
    try:
        datetime.fromisoformat(value)
        return True
    except ValueError:
        return False


def test_case_response_payload_shape_matches_cases_page_expectations() -> None:
    payload = CaseResponse(
        id=uuid4(),
        title="Case Alpha",
        description="Investigation baseline",
        status="OPEN",
        created_by=uuid4(),
        created_at=datetime(2026, 4, 14, 9, 30, 0),
    ).model_dump(mode="json")

    assert set(payload.keys()) == {"id", "title", "description", "status", "created_by", "created_at"}
    assert isinstance(payload["id"], str)
    assert isinstance(payload["title"], str)
    assert payload["status"] in {"OPEN", "CLOSED", "ARCHIVED"}
    assert isinstance(payload["created_by"], str)
    assert isinstance(payload["created_at"], str)
    assert _is_iso_like(payload["created_at"])


def test_case_note_payload_shape_matches_cases_page_expectations() -> None:
    payload = CaseNoteResponse(
        id=uuid4(),
        case_id=uuid4(),
        author_id=uuid4(),
        note="Verified timeline event",
        note_type="GENERAL",
        signature="abc123",
        signature_key_id="evidex-custody-signing-v1",
        signature_valid=True,
        created_at=datetime(2026, 4, 14, 10, 0, 0),
    ).model_dump(mode="json")

    assert set(payload.keys()) == {
        "id",
        "case_id",
        "author_id",
        "note",
        "note_type",
        "signature",
        "signature_key_id",
        "signature_valid",
        "created_at",
    }
    assert payload["note_type"] in {"GENERAL", "FINDING", "ACTION", "LEGAL"}
    assert isinstance(payload["signature_valid"], bool)
    assert isinstance(payload["created_at"], str)
    assert _is_iso_like(payload["created_at"])


def test_alert_response_payload_shape_matches_alerts_page_expectations() -> None:
    link = SecurityAlertIncidentLinkResponse(
        id=uuid4(),
        alert_id=uuid4(),
        incident_reference="INC-20260414-ABCD1234",
        incident_status="OPEN",
        linked_by=uuid4(),
        linked_at=datetime(2026, 4, 14, 11, 0, 0),
        notes="Escalated to incident workflow",
        updated_at=datetime(2026, 4, 14, 11, 5, 0),
    )

    payload = SecurityAlertResponse(
        id=uuid4(),
        user_id=uuid4(),
        alert_type="BRUTE_FORCE",
        severity="HIGH",
        description="Excessive login failures detected",
        created_at=datetime(2026, 4, 14, 10, 45, 0),
        resolved=False,
        resolved_at=None,
        incident_link=link,
    ).model_dump(mode="json")

    assert set(payload.keys()) == {
        "id",
        "user_id",
        "alert_type",
        "severity",
        "description",
        "created_at",
        "resolved",
        "resolved_at",
        "incident_link",
    }
    assert payload["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert isinstance(payload["resolved"], bool)
    assert isinstance(payload["created_at"], str)
    assert _is_iso_like(payload["created_at"])

    incident_link = payload["incident_link"]
    assert isinstance(incident_link, dict)
    assert set(incident_link.keys()) == {
        "id",
        "alert_id",
        "incident_reference",
        "incident_status",
        "linked_by",
        "linked_at",
        "notes",
        "updated_at",
    }


def test_alert_rule_payload_shape_matches_alerts_page_expectations() -> None:
    payload = AlertRuleResponse(
        id=uuid4(),
        name="Mass Access Burst",
        description="Escalate if evidence views spike",
        alert_type="MASS_ACCESS",
        severity="HIGH",
        keyword="download",
        min_occurrences=5,
        window_minutes=10,
        escalate_severity="CRITICAL",
        enabled=True,
        created_by=uuid4(),
        created_at=datetime(2026, 4, 14, 8, 0, 0),
        updated_at=datetime(2026, 4, 14, 8, 30, 0),
    ).model_dump(mode="json")

    assert set(payload.keys()) == {
        "id",
        "name",
        "description",
        "alert_type",
        "severity",
        "keyword",
        "min_occurrences",
        "window_minutes",
        "escalate_severity",
        "enabled",
        "created_by",
        "created_at",
        "updated_at",
    }
    assert isinstance(payload["min_occurrences"], int)
    assert isinstance(payload["window_minutes"], int)
    assert isinstance(payload["enabled"], bool)
    assert payload["escalate_severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

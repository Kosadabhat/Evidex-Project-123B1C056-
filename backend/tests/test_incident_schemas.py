from datetime import datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.incident import (
    IncidentBundleResponse,
    IncidentCreateRequest,
    IncidentEventCreateRequest,
    IncidentResponse,
)


def test_incident_create_request_requires_minimum_title_length():
    with pytest.raises(ValidationError):
        IncidentCreateRequest(
            title="ab",
            description="Valid description for incident",
            severity="HIGH",
        )


def test_incident_event_create_request_defaults_to_note_event_type():
    payload = IncidentEventCreateRequest(notes="Responder note")
    assert payload.event_type == "NOTE"


def test_incident_bundle_response_schema_roundtrip():
    incident = IncidentResponse(
        id=uuid4(),
        incident_reference="INC-20260414-ABCD1234",
        title="Suspicious data export",
        description="Large export outside approved window",
        severity="HIGH",
        status="OPEN",
        source_alert_id=uuid4(),
        created_by=uuid4(),
        assigned_to=None,
        auto_generated=True,
        created_at=datetime(2026, 4, 14, 8, 30, 0),
        updated_at=datetime(2026, 4, 14, 8, 35, 0),
        closed_at=None,
        closed_by=None,
    )

    bundle = IncidentBundleResponse(
        incident=incident,
        linked_alert_ids=[uuid4()],
        related_evidence_ids=[uuid4()],
        related_case_ids=[uuid4()],
        timeline=[],
        generated_at=datetime(2026, 4, 14, 9, 0, 0),
    )

    assert bundle.incident.incident_reference.startswith("INC-")
    assert len(bundle.linked_alert_ids) == 1

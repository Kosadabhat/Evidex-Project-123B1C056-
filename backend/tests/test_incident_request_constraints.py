import pytest
from pydantic import ValidationError

from app.schemas.incident import (
    IncidentAssignmentRequest,
    IncidentEventCreateRequest,
    IncidentStatusUpdateRequest,
)


def test_incident_status_update_request_rejects_short_status():
    with pytest.raises(ValidationError):
        IncidentStatusUpdateRequest(status="ok", note="Too short status")


def test_incident_assignment_request_requires_valid_uuid():
    with pytest.raises(ValidationError):
        IncidentAssignmentRequest(assigned_to="not-a-uuid", note="assign")


def test_incident_event_request_rejects_too_long_event_type():
    with pytest.raises(ValidationError):
        IncidentEventCreateRequest(event_type="X" * 61, notes="overflow")

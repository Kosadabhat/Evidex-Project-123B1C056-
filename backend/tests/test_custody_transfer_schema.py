import pytest
from pydantic import ValidationError

from app.schemas.custody import CustodyTransferDecisionRequest


def test_custody_transfer_decision_accept_is_valid():
    payload = CustodyTransferDecisionRequest(decision="ACCEPT", response_notes="Approved")
    assert payload.decision == "ACCEPT"


def test_custody_transfer_decision_reject_is_valid():
    payload = CustodyTransferDecisionRequest(decision="REJECT", response_notes="Declined")
    assert payload.decision == "REJECT"


def test_custody_transfer_decision_invalid_value_raises():
    with pytest.raises(ValidationError):
        CustodyTransferDecisionRequest(decision="MAYBE")

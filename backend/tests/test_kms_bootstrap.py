from app.services.kms import validate_kms_bootstrap


def test_kms_bootstrap_returns_ready_status_for_default_provider():
    status = validate_kms_bootstrap()

    assert status["ready"] is True
    assert "provider" in status
    assert "key_id" in status

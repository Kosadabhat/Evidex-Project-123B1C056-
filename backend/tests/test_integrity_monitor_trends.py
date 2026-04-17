from datetime import datetime

from app.schemas.evidence import (
    IntegrityDriftPoint,
    IntegrityDriftTrendResponse,
    IntegrityMonitorRunHistoryResponse,
    IntegrityMonitorRunResponse,
    IntegrityMonitorRuntimeResponse,
)


def test_monitor_runtime_schema_accepts_policy_payload():
    payload = IntegrityMonitorRuntimeResponse(
        enabled=True,
        running=True,
        last_error=None,
        last_run_by_profile={"STANDARD": "2026-01-01T00:00:00"},
        policies={
            "STANDARD": {
                "interval_minutes": 30,
                "max_items": 500,
                "retry_attempts": 1,
                "escalation_threshold": 1,
                "description": "Default",
            }
        },
    )

    assert payload.enabled is True
    assert payload.running is True
    assert "STANDARD" in payload.policies


def test_monitor_history_and_drift_schema_roundtrip():
    run = IntegrityMonitorRunResponse(
        run_id="run-1",
        profile="STANDARD",
        status="SUCCESS",
        total_selected=10,
        total_checked=10,
        valid_count=10,
        compromised_count=0,
        file_missing_count=0,
        decryption_failed_count=0,
        unknown_count=0,
        retry_count=1,
        started_at=datetime(2026, 1, 1, 10, 0, 0),
        completed_at=datetime(2026, 1, 1, 10, 1, 0),
        duration_ms=60000,
        error_details=None,
    )

    history = IntegrityMonitorRunHistoryResponse(days=7, profile="STANDARD", runs=[run])
    drift = IntegrityDriftTrendResponse(
        days=30,
        profile="STANDARD",
        points=[
            IntegrityDriftPoint(
                day="2026-01-01",
                runs=1,
                checked=10,
                valid=10,
                drift_failures=0,
                drift_rate=0.0,
                run_success_rate=100.0,
            )
        ],
        summary={"total_runs": 1, "drift_rate": 0.0, "run_success_rate": 100.0},
    )

    assert history.runs[0].run_id == "run-1"
    assert drift.points[0].run_success_rate == 100.0

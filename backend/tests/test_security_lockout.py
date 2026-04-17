from datetime import datetime, timedelta, timezone

from app.utils.lockout_utils import calculate_lockout_remaining_minutes


def test_lockout_remaining_minutes_positive():
    now = datetime.now(timezone.utc)
    lockout_started_at = now - timedelta(minutes=5)

    remaining = calculate_lockout_remaining_minutes(
        lockout_started_at=lockout_started_at,
        now=now,
        lockout_minutes=15,
    )

    assert remaining == 10


def test_lockout_remaining_minutes_expires_to_zero():
    now = datetime.now(timezone.utc)
    lockout_started_at = now - timedelta(minutes=20)

    remaining = calculate_lockout_remaining_minutes(
        lockout_started_at=lockout_started_at,
        now=now,
        lockout_minutes=15,
    )

    assert remaining == 0

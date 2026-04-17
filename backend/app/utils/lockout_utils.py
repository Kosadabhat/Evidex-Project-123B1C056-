"""Pure account lockout timing helpers (no database dependencies)."""

from datetime import datetime, timedelta
import math
from typing import Optional


def calculate_lockout_remaining_minutes(
    lockout_started_at: datetime,
    now: Optional[datetime] = None,
    lockout_minutes: int = 15,
) -> int:
    """Calculate remaining lockout time in whole minutes."""

    if now is None:
        now = datetime.utcnow()

    lockout_ends_at = lockout_started_at + timedelta(minutes=lockout_minutes)
    remaining_seconds = (lockout_ends_at - now).total_seconds()

    if remaining_seconds <= 0:
        return 0

    return max(1, math.ceil(remaining_seconds / 60))

"""Password history and rotation policy services."""

from datetime import datetime, timedelta
from typing import Optional
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.security import verify_password
from app.db.models import PasswordHistory

PASSWORD_HISTORY_LIMIT = 5
PASSWORD_ROTATION_DAYS = 90


def record_password_history(db: Session, user_id: UUID, password_hash: str, commit: bool = True) -> None:
    """Persist a password hash snapshot for history checks."""

    db.add(
        PasswordHistory(
            user_id=user_id,
            password_hash=password_hash,
            created_at=datetime.utcnow(),
        )
    )
    if commit:
        db.commit()


def bootstrap_password_history(db: Session, user_id: UUID, password_hash: str) -> None:
    """Create initial history entry for legacy accounts if none exists."""

    existing = db.query(PasswordHistory).filter(PasswordHistory.user_id == user_id).first()
    if existing:
        return

    record_password_history(db, user_id, password_hash, commit=True)


def is_password_reused(db: Session, user_id: UUID, candidate_password: str, history_limit: int = PASSWORD_HISTORY_LIMIT) -> bool:
    """Return True when candidate password matches recent historical hashes."""

    entries = (
        db.query(PasswordHistory)
        .filter(PasswordHistory.user_id == user_id)
        .order_by(PasswordHistory.created_at.desc())
        .limit(history_limit)
        .all()
    )

    for entry in entries:
        if verify_password(candidate_password, entry.password_hash):
            return True

    return False


def password_rotation_due(
    db: Session,
    user_id: UUID,
    max_age_days: int = PASSWORD_ROTATION_DAYS,
    now: Optional[datetime] = None,
) -> bool:
    """Return True when password is older than the configured rotation window."""

    latest = (
        db.query(PasswordHistory)
        .filter(PasswordHistory.user_id == user_id)
        .order_by(PasswordHistory.created_at.desc())
        .first()
    )

    if not latest:
        return False

    current_time = now or datetime.utcnow()
    return latest.created_at <= current_time - timedelta(days=max_age_days)

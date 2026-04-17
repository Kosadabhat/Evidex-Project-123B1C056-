"""Session revocation service for logout and revoke-all flows."""

from datetime import datetime
from uuid import UUID
from sqlalchemy.orm import Session

from app.db.models import TokenRevocation, UserSessionPolicy
from app.core.security import hash_session_token


def revoke_token(db: Session, user_id: UUID, token: str, reason: str = "USER_LOGOUT") -> TokenRevocation:
    token_hash = hash_session_token(token)

    existing = db.query(TokenRevocation).filter(TokenRevocation.token_hash == token_hash).first()
    if existing:
        return existing

    revocation = TokenRevocation(
        user_id=user_id,
        token_hash=token_hash,
        reason=reason,
        revoked_at=datetime.utcnow(),
    )
    db.add(revocation)
    db.commit()
    db.refresh(revocation)
    return revocation


def revoke_all_sessions(db: Session, user_id: UUID) -> UserSessionPolicy:
    now = datetime.utcnow()
    policy = db.query(UserSessionPolicy).filter(UserSessionPolicy.user_id == user_id).first()

    if policy is None:
        policy = UserSessionPolicy(
            user_id=user_id,
            revoke_before=now,
            updated_at=now,
        )
        db.add(policy)
    else:
        policy.revoke_before = now
        policy.updated_at = now

    db.commit()
    db.refresh(policy)
    return policy

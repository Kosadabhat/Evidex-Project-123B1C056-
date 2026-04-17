"""TOTP MFA service helpers and persistence operations."""
from datetime import datetime
from uuid import UUID
from typing import Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.db.models import MfaCredential
from app.utils.mfa_utils import (
    generate_mfa_secret,
    build_provisioning_uri,
    verify_totp_code,
)


def get_mfa_credential(db: Session, user_id: UUID) -> Optional[MfaCredential]:
    return db.query(MfaCredential).filter(MfaCredential.user_id == user_id).first()


def is_mfa_enabled(db: Session, user_id: UUID) -> bool:
    credential = get_mfa_credential(db, user_id)
    return bool(credential and credential.enabled)


def create_or_rotate_mfa_secret(db: Session, user_id: UUID) -> MfaCredential:
    """Create or rotate pending MFA secret and keep MFA disabled until verified."""
    credential = get_mfa_credential(db, user_id)

    if credential is None:
        credential = MfaCredential(
            user_id=user_id,
            secret=generate_mfa_secret(),
            enabled=False,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
        )
        db.add(credential)
    else:
        credential.secret = generate_mfa_secret()
        credential.enabled = False
        credential.enabled_at = None
        credential.last_verified_at = None
        credential.updated_at = datetime.utcnow()

    db.commit()
    db.refresh(credential)
    return credential


def enable_mfa(db: Session, user_id: UUID, code: str) -> MfaCredential:
    credential = get_mfa_credential(db, user_id)

    if credential is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA setup not initialized. Call /auth/mfa/setup first.",
        )

    if not verify_totp_code(credential.secret, code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )

    now = datetime.utcnow()
    credential.enabled = True
    credential.enabled_at = now
    credential.last_verified_at = now
    credential.updated_at = now

    db.commit()
    db.refresh(credential)
    return credential


def verify_enabled_mfa(db: Session, user_id: UUID, code: str) -> bool:
    credential = get_mfa_credential(db, user_id)

    if credential is None or not credential.enabled:
        return False

    if not verify_totp_code(credential.secret, code):
        return False

    credential.last_verified_at = datetime.utcnow()
    credential.updated_at = datetime.utcnow()
    db.commit()
    return True


def disable_mfa(db: Session, user_id: UUID) -> MfaCredential:
    credential = get_mfa_credential(db, user_id)

    if credential is None or not credential.enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is not enabled for this account.",
        )

    credential.enabled = False
    credential.updated_at = datetime.utcnow()

    db.commit()
    db.refresh(credential)
    return credential

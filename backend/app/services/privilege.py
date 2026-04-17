"""
Just-In-Time Privilege Elevation Service

Implements temporary privilege escalation following zero trust principles:
- No permanent elevated access
- Time-bound permissions (auto-expire)
- Explicit grant and revocation
- Full audit trail
- Least privilege by default

Use Cases:
- Temporary admin access for specific tasks
- Emergency response scenarios
- Auditor access for compliance reviews
- Investigator elevation for critical cases
"""

from datetime import datetime, timedelta
from typing import Optional, List, Dict
from uuid import UUID
from sqlalchemy.orm import Session
from fastapi import HTTPException, status
from app.db.models import TemporaryPrivilege, User, AuditLog
from app.services.audit import log_audit_event

# Privilege Configuration
DEFAULT_ELEVATION_DURATION_MINUTES = 15  # Default: 15 minutes
MAX_ELEVATION_DURATION_MINUTES = 60  # Max: 1 hour
MIN_ELEVATION_DURATION_MINUTES = 5  # Min: 5 minutes

# Allowed role transitions
ALLOWED_ELEVATIONS = {
    "admin": ["TEMP_ADMIN"],  # Admin can grant temp admin
    "investigator": [],  # Investigators cannot grant privileges
    "auditor": [],  # Auditors cannot grant privileges
    "user": []  # Users cannot grant privileges
}

ALLOWED_TARGET_ROLES = {
    "TEMP_ADMIN": ["investigator", "auditor"],  # Can elevate investigators/auditors to temp admin
    "TEMP_AUDITOR": ["investigator"],  # Can elevate investigators to temp auditor
    "TEMP_INVESTIGATOR": ["user"]  # Can elevate users to temp investigator
}

def grant_temporary_privilege(
    db: Session,
    target_user_id: UUID,
    elevated_role: str,
    granted_by_user_id: UUID,
    duration_minutes: int = DEFAULT_ELEVATION_DURATION_MINUTES,
    reason: Optional[str] = None
) -> TemporaryPrivilege:
    """
    Grant temporary elevated privilege to a user
    
    Zero Trust Principle: Just-in-time access with automatic expiration.
    All grants are logged and audited.
    
    Args:
        db: Database session
        target_user_id: User receiving privilege
        elevated_role: Role to grant (TEMP_ADMIN, TEMP_AUDITOR, etc.)
        granted_by_user_id: User granting privilege (must be admin)
        duration_minutes: How long privilege lasts
        reason: Why privilege is being granted
    
    Returns:
        TemporaryPrivilege record
    
    Raises:
        HTTPException: 403 if granter lacks permission
        HTTPException: 400 if invalid role or duration
    """
    
    # Validate granter has permission
    granter = db.query(User).filter(User.id == granted_by_user_id).first()
    if not granter:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Granting user not found"
        )
    
    if granter.role not in ALLOWED_ELEVATIONS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User with role '{granter.role}' cannot grant privileges"
        )
    
    if elevated_role not in ALLOWED_ELEVATIONS[granter.role]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User with role '{granter.role}' cannot grant '{elevated_role}' privilege"
        )
    
    # Validate target user exists
    target_user = db.query(User).filter(User.id == target_user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found"
        )
    
    # Validate target user's role is eligible for elevation
    if elevated_role in ALLOWED_TARGET_ROLES:
        if target_user.role not in ALLOWED_TARGET_ROLES[elevated_role]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"User with role '{target_user.role}' cannot be elevated to '{elevated_role}'"
            )
    
    # Validate duration
    if duration_minutes < MIN_ELEVATION_DURATION_MINUTES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Duration must be at least {MIN_ELEVATION_DURATION_MINUTES} minutes"
        )
    
    if duration_minutes > MAX_ELEVATION_DURATION_MINUTES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Duration cannot exceed {MAX_ELEVATION_DURATION_MINUTES} minutes"
        )
    
    # Check for existing active privileges
    existing_active = db.query(TemporaryPrivilege).filter(
        TemporaryPrivilege.user_id == target_user_id,
        TemporaryPrivilege.revoked == False,
        TemporaryPrivilege.expires_at > datetime.utcnow()
    ).first()
    
    if existing_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"User already has active privilege '{existing_active.elevated_role}' until {existing_active.expires_at}"
        )
    
    # Create privilege grant
    expires_at = datetime.utcnow() + timedelta(minutes=duration_minutes)
    
    privilege = TemporaryPrivilege(
        user_id=target_user_id,
        elevated_role=elevated_role,
        granted_by=granted_by_user_id,
        granted_at=datetime.utcnow(),
        expires_at=expires_at,
        revoked=False,
        reason=reason
    )
    
    db.add(privilege)
    db.commit()
    db.refresh(privilege)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="PRIVILEGE_GRANTED",
        user_id=granted_by_user_id,
        resource_type="TEMPORARY_PRIVILEGE",
        resource_id=str(privilege.id),
        details=f"Granted {elevated_role} to user {target_user_id} for {duration_minutes}m. Reason: {reason or 'None provided'}"
    )
    
    # Also log for target user
    log_audit_event(
        db=db,
        action="PRIVILEGE_RECEIVED",
        user_id=target_user_id,
        resource_type="TEMPORARY_PRIVILEGE",
        resource_id=str(privilege.id),
        details=f"Received {elevated_role} from user {granted_by_user_id} for {duration_minutes}m"
    )
    
    return privilege

def revoke_temporary_privilege(
    db: Session,
    privilege_id: UUID,
    revoked_by_user_id: UUID,
    reason: Optional[str] = None
) -> TemporaryPrivilege:
    """
    Revoke temporary privilege before expiration
    
    Zero Trust Principle: Explicit revocation with audit trail.
    
    Args:
        db: Database session
        privilege_id: Privilege UUID
        revoked_by_user_id: User revoking privilege
        reason: Why privilege is being revoked
    
    Returns:
        Updated TemporaryPrivilege record
    
    Raises:
        HTTPException: 404 if privilege not found
        HTTPException: 400 if already revoked/expired
    """
    
    privilege = db.query(TemporaryPrivilege).filter(
        TemporaryPrivilege.id == privilege_id
    ).first()
    
    if not privilege:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Privilege not found"
        )
    
    if privilege.revoked:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Privilege already revoked"
        )
    
    if privilege.expires_at <= datetime.utcnow():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Privilege already expired"
        )
    
    # Revoke privilege
    privilege.revoked = True
    privilege.revoked_at = datetime.utcnow()
    privilege.revoked_by = revoked_by_user_id
    
    db.commit()
    db.refresh(privilege)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="PRIVILEGE_REVOKED",
        user_id=revoked_by_user_id,
        resource_type="TEMPORARY_PRIVILEGE",
        resource_id=str(privilege.id),
        details=f"Revoked {privilege.elevated_role} from user {privilege.user_id}. Reason: {reason or 'None provided'}"
    )
    
    # Also log for target user
    log_audit_event(
        db=db,
        action="PRIVILEGE_REMOVED",
        user_id=privilege.user_id,
        resource_type="TEMPORARY_PRIVILEGE",
        resource_id=str(privilege.id),
        details=f"Privilege {privilege.elevated_role} revoked by user {revoked_by_user_id}"
    )
    
    return privilege

def list_active_privileges(db: Session, user_id: Optional[UUID] = None) -> List[TemporaryPrivilege]:
    """
    List all active temporary privileges
    
    Args:
        db: Database session
        user_id: Optional - filter by user
    
    Returns:
        List of active TemporaryPrivilege records
    """
    
    query = db.query(TemporaryPrivilege).filter(
        TemporaryPrivilege.revoked == False,
        TemporaryPrivilege.expires_at > datetime.utcnow()
    )
    
    if user_id:
        query = query.filter(TemporaryPrivilege.user_id == user_id)
    
    return query.order_by(TemporaryPrivilege.expires_at.asc()).all()

def cleanup_expired_privileges(db: Session) -> int:
    """
    Cleanup expired privileges (for maintenance jobs)
    
    This is a background task that can be run periodically.
    While privileges auto-expire based on expires_at, this
    can be used for reporting or cleanup.
    
    Args:
        db: Database session
    
    Returns:
        Number of privileges that were expired
    """
    
    # Find non-revoked but expired privileges
    expired = db.query(TemporaryPrivilege).filter(
        TemporaryPrivilege.revoked == False,
        TemporaryPrivilege.expires_at <= datetime.utcnow()
    ).all()
    
    count = len(expired)
    
    # Note: We don't actually need to revoke them since they're expired
    # But we could mark them for audit purposes if needed
    
    return count

def get_privilege_history(db: Session, user_id: UUID) -> List[TemporaryPrivilege]:
    """
    Get privilege history for a user (admin only)
    
    Args:
        db: Database session
        user_id: User UUID
    
    Returns:
        List of all TemporaryPrivilege records for user
    """
    
    return db.query(TemporaryPrivilege).filter(
        TemporaryPrivilege.user_id == user_id
    ).order_by(TemporaryPrivilege.granted_at.desc()).all()

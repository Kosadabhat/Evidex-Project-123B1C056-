"""
Zero Trust Security Service

Implements zero trust principles:
- Never trust, always verify
- Assume breach
- Verify explicitly
- Use least privileged access
- Apply defense in depth

Key Features:
1. Re-authentication for sensitive operations
2. Context-aware access validation
3. Token freshness enforcement
4. Behavioral anomaly detection (generates alerts, does not block)
"""

from datetime import datetime, timedelta
from typing import Optional, Dict, Tuple
from uuid import UUID
from sqlalchemy.orm import Session
from fastapi import HTTPException, status, Request
from app.db.models import AuthenticationSession, User, AuditLog, SecurityAlert
from app.services.audit import log_audit_event, get_client_ip
from app.core.security import hash_session_token

# Zero Trust Configuration
SENSITIVE_ACTIONS_MAX_AGE_MINUTES = 5  # Require fresh auth within 5 minutes
STANDARD_SESSION_MAX_AGE_HOURS = 8  # Standard session validity
OFF_HOURS_START = 22  # 10 PM
OFF_HOURS_END = 6  # 6 AM
HIGH_FREQUENCY_THRESHOLD = 20  # Actions per hour threshold

def require_fresh_authentication(
    db: Session,
    user_id: UUID,
    max_age_minutes: int = SENSITIVE_ACTIONS_MAX_AGE_MINUTES
) -> bool:
    """
    Verify user has recently authenticated (fresh auth)
    
    Zero Trust Principle: For sensitive operations, verify the user 
    authenticated recently with their password (not just a valid token).
    
    Args:
        db: Database session
        user_id: User UUID
        max_age_minutes: Maximum age of authentication in minutes
    
    Returns:
        True if authentication is fresh
    
    Raises:
        HTTPException: 403 if authentication is stale
    """
    
    # Get most recent FRESH authentication session
    cutoff_time = datetime.utcnow() - timedelta(minutes=max_age_minutes)
    
    recent_fresh_auth = db.query(AuthenticationSession).filter(
        AuthenticationSession.user_id == user_id,
        AuthenticationSession.fresh == True,
        AuthenticationSession.authenticated_at >= cutoff_time
    ).order_by(AuthenticationSession.authenticated_at.desc()).first()
    
    if not recent_fresh_auth:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"This action requires re-authentication. Please log in again (required within {max_age_minutes} minutes)."
        )
    
    return True

def record_authentication(
    db: Session,
    user_id: UUID,
    session_token: str,
    fresh: bool = True,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None
) -> AuthenticationSession:
    """
    Record authentication event for zero trust tracking
    
    Args:
        db: Database session
        user_id: User UUID
        session_token: JWT token ID or session identifier
        fresh: True if password was entered, False for token refresh
        ip_address: Client IP
        user_agent: Client user agent
    
    Returns:
        AuthenticationSession record
    """
    
    auth_session = AuthenticationSession(
        user_id=user_id,
        authenticated_at=datetime.utcnow(),
        ip_address=ip_address,
        user_agent=user_agent,
        session_token=hash_session_token(session_token),
        fresh=fresh
    )
    
    db.add(auth_session)
    db.commit()
    db.refresh(auth_session)
    
    return auth_session

def validate_context(
    db: Session,
    user_id: UUID,
    action: str,
    request: Optional[Request] = None
) -> Dict[str, bool]:
    """
    Validate access context and detect anomalies
    
    Zero Trust Principle: Context matters. Detect unusual patterns
    but do NOT block by default (generate alerts instead).
    
    Checks:
    - Off-hours access (generates alert)
    - High-frequency actions (generates alert)
    - IP address changes (generates warning alert)
    
    Args:
        db: Database session
        user_id: User UUID
        action: Action being performed
        request: FastAPI request object
    
    Returns:
        Dict with anomaly flags:
        {
            "off_hours": bool,
            "high_frequency": bool,
            "ip_change": bool,
            "context_is_normal": bool
        }
    """
    
    anomalies = {
        "off_hours": False,
        "high_frequency": False,
        "ip_change": False,
        "context_is_normal": True
    }
    
    current_hour = datetime.utcnow().hour
    current_ip = get_client_ip(request) if request else None
    
    # Check 1: Off-hours access
    if OFF_HOURS_START <= current_hour or current_hour < OFF_HOURS_END:
        anomalies["off_hours"] = True
        anomalies["context_is_normal"] = False
        
        # Generate alert (LOW severity - informational)
        alert = SecurityAlert(
            user_id=user_id,
            alert_type="OFF_HOURS_ACCESS",
            severity="LOW",
            description=f"User performed action '{action}' during off-hours ({current_hour}:00 UTC)"
        )
        db.add(alert)
    
    # Check 2: High-frequency actions
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    recent_actions = db.query(AuditLog).filter(
        AuditLog.user_id == user_id,
        AuditLog.timestamp >= one_hour_ago
    ).count()
    
    if recent_actions > HIGH_FREQUENCY_THRESHOLD:
        anomalies["high_frequency"] = True
        anomalies["context_is_normal"] = False
        
        # Generate alert (MEDIUM severity)
        alert = SecurityAlert(
            user_id=user_id,
            alert_type="HIGH_FREQUENCY_ACCESS",
            severity="MEDIUM",
            description=f"User performed {recent_actions} actions in the last hour (threshold: {HIGH_FREQUENCY_THRESHOLD})"
        )
        db.add(alert)
    
    # Check 3: IP address change
    if current_ip:
        recent_session = db.query(AuthenticationSession).filter(
            AuthenticationSession.user_id == user_id
        ).order_by(AuthenticationSession.authenticated_at.desc()).first()
        
        if recent_session and recent_session.ip_address and recent_session.ip_address != current_ip:
            anomalies["ip_change"] = True
            anomalies["context_is_normal"] = False
            
            # Generate alert (LOW severity - informational)
            alert = SecurityAlert(
                user_id=user_id,
                alert_type="IP_ADDRESS_CHANGE",
                severity="LOW",
                description=f"User IP changed from {recent_session.ip_address} to {current_ip}"
            )
            db.add(alert)
    
    db.commit()
    
    return anomalies

def check_temporary_privilege(db: Session, user_id: UUID) -> Optional[str]:
    """
    Check if user has active temporary elevated privileges
    
    Zero Trust Principle: Just-in-time access. Check for time-bound
    privilege elevations that haven't expired.
    
    Args:
        db: Database session
        user_id: User UUID
    
    Returns:
        Elevated role name if active, None otherwise
    """
    
    from app.db.models import TemporaryPrivilege
    
    # Find active (non-revoked, non-expired) privilege
    active_privilege = db.query(TemporaryPrivilege).filter(
        TemporaryPrivilege.user_id == user_id,
        TemporaryPrivilege.revoked == False,
        TemporaryPrivilege.expires_at > datetime.utcnow()
    ).first()
    
    if active_privilege:
        return active_privilege.elevated_role
    
    return None

def get_effective_role(db: Session, user: User) -> str:
    """
    Get user's effective role (considering temporary privileges)
    
    Zero Trust Principle: Transparent privilege escalation.
    
    Args:
        db: Database session
        user: User object
    
    Returns:
        Effective role (may be elevated)
    """
    
    # Check for temporary privilege
    temp_role = check_temporary_privilege(db, user.id)
    
    if temp_role:
        # Map temporary roles to actual roles
        if temp_role == "TEMP_ADMIN":
            return "admin"
        elif temp_role == "TEMP_AUDITOR":
            return "auditor"
        elif temp_role == "TEMP_INVESTIGATOR":
            return "investigator"
    
    # Return base role
    return user.role

def verify_no_policy_violation(
    db: Session,
    evidence_id: UUID,
    action: str
) -> Tuple[bool, Optional[str]]:
    """
    Verify action does not violate security policies
    
    Zero Trust Principle: Policy-based access control.
    Check for legal holds, retention policies, etc.
    
    Args:
        db: Database session
        evidence_id: Evidence UUID
        action: Action being attempted (DELETE, TRANSFER, etc.)
    
    Returns:
        Tuple of (allowed: bool, violation_reason: Optional[str])
    """
    
    from app.db.models import Evidence
    
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    
    if not evidence:
        return False, "Evidence not found"
    
    # Check for legal hold (HTTP 409 - Conflict)
    if action == "DELETE" and evidence.status == "LEGAL_HOLD":
        return False, "Evidence is on legal hold and cannot be deleted"
    
    # Check if already deleted
    if evidence.status == "DELETED":
        return False, "Evidence has already been deleted"
    
    # Future: Add more policy checks
    # - Retention period validation
    # - Compliance requirements
    # - Case status checks
    
    return True, None

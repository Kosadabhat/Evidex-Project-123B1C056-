"""Security monitoring and threat detection service"""
from datetime import datetime, timedelta
from typing import Optional, Dict, Tuple
from uuid import UUID
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.core.config import security_config
from app.db.models import SecurityAlert, AuditLog, SecurityAlertRule
from app.services.audit import log_audit_event
from app.utils.lockout_utils import calculate_lockout_remaining_minutes

# Detection thresholds (configurable constants)
BRUTE_FORCE_THRESHOLD = security_config.BRUTE_FORCE_THRESHOLD  # Failed login attempts
BRUTE_FORCE_WINDOW_MINUTES = security_config.BRUTE_FORCE_WINDOW_MINUTES  # Time window
MASS_ACCESS_THRESHOLD = security_config.MASS_ACCESS_THRESHOLD  # Evidence access actions
MASS_ACCESS_WINDOW_MINUTES = security_config.MASS_ACCESS_WINDOW_MINUTES  # Time window
UNAUTHORIZED_ACCESS_THRESHOLD = 10  # 403 errors
UNAUTHORIZED_ACCESS_WINDOW_MINUTES = 10  # Time window
ACCOUNT_LOCKOUT_DURATION_MINUTES = 15

class AlertType:
    """Security alert type constants"""
    BRUTE_FORCE = "BRUTE_FORCE"
    MASS_EVIDENCE_ACCESS = "MASS_EVIDENCE_ACCESS"
    INTEGRITY_FAILURE = "INTEGRITY_FAILURE"
    UNAUTHORIZED_ACCESS_ATTEMPTS = "UNAUTHORIZED_ACCESS_ATTEMPTS"

class Severity:
    """Alert severity levels"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def _maybe_create_incident_for_alert(db: Session, alert: SecurityAlert) -> None:
    """Auto-create incident records for severe alerts to speed response workflows."""

    if alert.severity.upper() not in {Severity.HIGH, Severity.CRITICAL}:
        return

    from app.services.incidents import create_incident_from_alert

    create_incident_from_alert(db, alert, actor_id=alert.user_id)


def is_account_locked(
    db: Session,
    user_id: UUID,
    now: Optional[datetime] = None,
    lockout_minutes: int = ACCOUNT_LOCKOUT_DURATION_MINUTES,
) -> Tuple[bool, int]:
    """Determine whether user is currently locked out after brute-force detection."""

    if now is None:
        now = datetime.utcnow()

    lockout_window_start = now - timedelta(minutes=lockout_minutes)

    latest_bruteforce_alert = db.query(SecurityAlert).filter(
        SecurityAlert.user_id == user_id,
        SecurityAlert.alert_type == AlertType.BRUTE_FORCE,
        SecurityAlert.created_at >= lockout_window_start,
    ).order_by(SecurityAlert.created_at.desc()).first()

    if not latest_bruteforce_alert:
        return False, 0

    remaining_minutes = calculate_lockout_remaining_minutes(
        lockout_started_at=latest_bruteforce_alert.created_at,
        now=now,
        lockout_minutes=lockout_minutes,
    )

    if remaining_minutes <= 0:
        return False, 0

    return True, remaining_minutes

def create_security_alert(
    db: Session,
    alert_type: str,
    severity: str,
    description: str,
    user_id: Optional[UUID] = None
) -> SecurityAlert:
    """
    Create a security alert
    
    Args:
        db: Database session
        alert_type: Type of alert (e.g., BRUTE_FORCE)
        severity: Severity level (LOW, MEDIUM, HIGH, CRITICAL)
        description: Human-readable description
        user_id: Optional user ID if alert is user-specific
    
    Returns:
        SecurityAlert: Created alert
    
    Security:
        - Alerts are append-only
        - Creates audit log entry
        - Prevents duplicate alerts within short time window
    """
    
    # Check for duplicate alert within last 5 minutes (prevent spam)
    five_minutes_ago = datetime.utcnow() - timedelta(minutes=5)
    existing_alert = db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == alert_type,
        SecurityAlert.user_id == user_id,
        SecurityAlert.created_at >= five_minutes_ago,
        SecurityAlert.resolved == False
    ).first()
    
    if existing_alert:
        # Don't create duplicate alert
        return existing_alert
    
    # Create alert
    alert = SecurityAlert(
        user_id=user_id,
        alert_type=alert_type,
        severity=severity,
        description=description
    )
    
    db.add(alert)
    db.commit()
    db.refresh(alert)
    
    # Log audit event
    log_audit_event(
        db=db,
        action="SECURITY_ALERT_CREATED",
        user_id=user_id,
        resource_type="SECURITY_ALERT",
        resource_id=str(alert.id)
    )

    # Evaluate custom administrator-managed alert rules.
    if alert.alert_type != "CUSTOM_RULE_TRIGGERED":
        _apply_custom_alert_rules(db, alert)

    _maybe_create_incident_for_alert(db, alert)
    
    return alert


def _rule_matches_alert(rule: SecurityAlertRule, alert: SecurityAlert) -> bool:
    if rule.alert_type and rule.alert_type.upper() != alert.alert_type.upper():
        return False
    if rule.severity and rule.severity.upper() != alert.severity.upper():
        return False
    if rule.keyword and rule.keyword.lower() not in alert.description.lower():
        return False
    return True


def _apply_custom_alert_rules(db: Session, alert: SecurityAlert) -> None:
    enabled_rules = db.query(SecurityAlertRule).filter(SecurityAlertRule.enabled == True).all()

    for rule in enabled_rules:
        if not _rule_matches_alert(rule, alert):
            continue

        window_start = datetime.utcnow() - timedelta(minutes=rule.window_minutes)
        matching_count = db.query(SecurityAlert).filter(
            SecurityAlert.created_at >= window_start,
            SecurityAlert.alert_type == (rule.alert_type.upper() if rule.alert_type else alert.alert_type),
        )

        if rule.severity:
            matching_count = matching_count.filter(SecurityAlert.severity == rule.severity.upper())

        if rule.keyword:
            matching_count = matching_count.filter(SecurityAlert.description.ilike(f"%{rule.keyword}%"))

        if matching_count.count() < rule.min_occurrences:
            continue

        description = (
            f"Custom rule '{rule.name}' triggered for alert {alert.id}: "
            f"{rule.description or 'No rule description provided.'}"
        )

        duplicate = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == "CUSTOM_RULE_TRIGGERED",
            SecurityAlert.user_id == alert.user_id,
            SecurityAlert.description == description,
            SecurityAlert.created_at >= window_start,
            SecurityAlert.resolved == False,
        ).first()
        if duplicate:
            continue

        custom_alert = SecurityAlert(
            user_id=alert.user_id,
            alert_type="CUSTOM_RULE_TRIGGERED",
            severity=rule.escalate_severity.upper(),
            description=description,
        )
        db.add(custom_alert)
        db.commit()
        db.refresh(custom_alert)

        log_audit_event(
            db=db,
            action="CUSTOM_ALERT_RULE_TRIGGERED",
            user_id=alert.user_id,
            resource_type="SECURITY_ALERT_RULE",
            resource_id=str(rule.id),
            details=f"source_alert_id={alert.id}; generated_alert_id={custom_alert.id}",
        )

        _maybe_create_incident_for_alert(db, custom_alert)

def detect_brute_force(
    db: Session,
    username: Optional[str] = None,
    ip_address: Optional[str] = None
) -> None:
    """
    Detect brute force login attempts
    
    Triggers alert if >5 LOGIN_FAILED events within 10 minutes
    for the same username or IP address
    
    Args:
        db: Database session
        username: Username being targeted
        ip_address: IP address attempting login
    """
    
    time_window = datetime.utcnow() - timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
    
    # Count failed login attempts by username
    if username:
        # Find user_id by username
        from app.db.models import User
        user = db.query(User).filter(User.username == username).first()
        
        if user:
            failed_attempts = db.query(AuditLog).filter(
                AuditLog.action == "LOGIN_FAILED",
                AuditLog.user_id == user.id,
                AuditLog.timestamp >= time_window
            ).count()
            
            if failed_attempts >= BRUTE_FORCE_THRESHOLD:
                create_security_alert(
                    db=db,
                    alert_type=AlertType.BRUTE_FORCE,
                    severity=Severity.HIGH,
                    description=f"Brute force attack detected: {failed_attempts} failed login attempts for user '{username}' in last {BRUTE_FORCE_WINDOW_MINUTES} minutes",
                    user_id=user.id
                )
    
    # Count failed login attempts by IP address
    if ip_address:
        failed_attempts_by_ip = db.query(AuditLog).filter(
            AuditLog.action == "LOGIN_FAILED",
            AuditLog.ip_address == ip_address,
            AuditLog.timestamp >= time_window
        ).count()
        
        if failed_attempts_by_ip >= BRUTE_FORCE_THRESHOLD:
            create_security_alert(
                db=db,
                alert_type=AlertType.BRUTE_FORCE,
                severity=Severity.HIGH,
                description=f"Brute force attack detected: {failed_attempts_by_ip} failed login attempts from IP {ip_address} in last {BRUTE_FORCE_WINDOW_MINUTES} minutes",
                user_id=None  # System alert
            )

def detect_mass_evidence_access(
    db: Session,
    user_id: UUID
) -> None:
    """
    Detect excessive evidence access
    
    Triggers alert if user performs >20 EVIDENCE_VIEWED or EVIDENCE_VERIFIED
    actions within 5 minutes
    
    Args:
        db: Database session
        user_id: User to check
    """
    
    time_window = datetime.utcnow() - timedelta(minutes=MASS_ACCESS_WINDOW_MINUTES)
    
    # Count evidence access actions
    access_count = db.query(AuditLog).filter(
        AuditLog.user_id == user_id,
        AuditLog.action.in_(["EVIDENCE_VIEWED", "EVIDENCE_VERIFIED"]),
        AuditLog.timestamp >= time_window
    ).count()
    
    if access_count >= MASS_ACCESS_THRESHOLD:
        # Escalate severity if this is a repeat offense
        recent_alerts = db.query(SecurityAlert).filter(
            SecurityAlert.user_id == user_id,
            SecurityAlert.alert_type == AlertType.MASS_EVIDENCE_ACCESS,
            SecurityAlert.created_at >= datetime.utcnow() - timedelta(hours=1),
            SecurityAlert.resolved == False
        ).count()
        
        severity = Severity.HIGH if recent_alerts > 0 else Severity.MEDIUM
        
        create_security_alert(
            db=db,
            alert_type=AlertType.MASS_EVIDENCE_ACCESS,
            severity=severity,
            description=f"Mass evidence access detected: {access_count} access actions in last {MASS_ACCESS_WINDOW_MINUTES} minutes",
            user_id=user_id
        )

def detect_integrity_failure(
    db: Session,
    evidence_id: UUID,
    user_id: UUID
) -> None:
    """
    Create CRITICAL alert when evidence integrity verification fails
    
    Args:
        db: Database session
        evidence_id: Evidence that failed verification
        user_id: User who triggered verification
    """
    
    create_security_alert(
        db=db,
        alert_type=AlertType.INTEGRITY_FAILURE,
        severity=Severity.CRITICAL,
        description=f"Evidence integrity verification FAILED for evidence {evidence_id}. Evidence may be compromised or tampered.",
        user_id=user_id
    )

def detect_unauthorized_access_attempts(
    db: Session,
    user_id: UUID
) -> None:
    """
    Detect repeated authorization failures (403 errors)
    
    Triggers alert if user receives >10 authorization failures
    within 10 minutes
    
    Args:
        db: Database session
        user_id: User attempting unauthorized access
    """
    
    time_window = datetime.utcnow() - timedelta(minutes=UNAUTHORIZED_ACCESS_WINDOW_MINUTES)
    
    # Count audit logs that might indicate 403 errors
    # We look for actions that failed due to permissions
    unauthorized_attempts = db.query(AuditLog).filter(
        AuditLog.user_id == user_id,
        AuditLog.action.like("%UNAUTHORIZED%"),
        AuditLog.timestamp >= time_window
    ).count()
    
    if unauthorized_attempts >= UNAUTHORIZED_ACCESS_THRESHOLD:
        create_security_alert(
            db=db,
            alert_type=AlertType.UNAUTHORIZED_ACCESS_ATTEMPTS,
            severity=Severity.MEDIUM,
            description=f"Repeated unauthorized access attempts: {unauthorized_attempts} authorization failures in last {UNAUTHORIZED_ACCESS_WINDOW_MINUTES} minutes",
            user_id=user_id
        )

def check_all_detections(
    db: Session,
    user_id: Optional[UUID] = None,
    username: Optional[str] = None,
    ip_address: Optional[str] = None
) -> None:
    """
    Run all security detection checks
    
    This is a convenience function to run multiple detections at once
    
    Args:
        db: Database session
        user_id: User to check (if applicable)
        username: Username to check for brute force
        ip_address: IP address to check for brute force
    """
    
    if username or ip_address:
        detect_brute_force(db, username, ip_address)
    
    if user_id:
        detect_mass_evidence_access(db, user_id)
        detect_unauthorized_access_attempts(db, user_id)

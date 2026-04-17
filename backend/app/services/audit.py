"""Audit logging service with cryptographic hash chaining"""
import hashlib
from datetime import datetime
from typing import Optional, Dict, Any, List
from uuid import UUID
from sqlalchemy.orm import Session
from app.db.models import AuditLog
from fastapi import Request
from app.core.config import security_config

def compute_hash(prev_hash: Optional[str], user_id: Optional[UUID], action: str, 
                 resource_id: Optional[str], timestamp: datetime) -> str:
    """Compute SHA-256 hash for audit log entry"""
    hash_input = f"{prev_hash or ''}{user_id or ''}{action}{resource_id or ''}{timestamp.isoformat()}"
    return hashlib.sha256(hash_input.encode()).hexdigest()

def log_audit_event(
    db: Session,
    action: str,
    user_id: Optional[UUID] = None,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None
) -> AuditLog:
    """Create a new audit log entry with hash chaining"""
    
    # Fetch the latest audit log entry to get prev_hash
    latest_log = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).first()
    prev_hash = latest_log.curr_hash if latest_log else None
    
    # Create timestamp
    timestamp = datetime.utcnow()
    
    # Compute current hash
    curr_hash = compute_hash(prev_hash, user_id, action, resource_id, timestamp)
    
    # Create audit log entry
    audit_log = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
        ip_address=ip_address,
        user_agent=user_agent,
        timestamp=timestamp,
        prev_hash=prev_hash,
        curr_hash=curr_hash
    )
    
    db.add(audit_log)
    db.commit()
    db.refresh(audit_log)
    
    return audit_log

def get_client_ip(request: Request) -> str:
    """Extract client IP address from request"""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

def get_user_agent(request: Request) -> str:
    """Extract user agent from request"""
    return request.headers.get("User-Agent", "unknown")


def verify_audit_log_chain(
    db: Session,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Verify cryptographic hash-chain integrity for audit logs in the selected window."""

    query = db.query(AuditLog)
    if start_date:
        query = query.filter(AuditLog.timestamp >= start_date)
    if end_date:
        query = query.filter(AuditLog.timestamp <= end_date)

    logs = query.order_by(AuditLog.timestamp.asc(), AuditLog.id.asc()).all()
    if not logs:
        return {
            "valid": True,
            "checked_count": 0,
            "started_at": start_date,
            "ended_at": end_date,
            "first_failure": None,
            "verified_at": datetime.utcnow(),
        }

    prev_hash = None
    checked_count = 0
    first_timestamp = logs[0].timestamp
    last_timestamp = logs[-1].timestamp

    for log in logs:
        checked_count += 1

        expected_hash = compute_hash(
            prev_hash=prev_hash,
            user_id=log.user_id,
            action=log.action,
            resource_id=log.resource_id,
            timestamp=log.timestamp,
        )

        if log.prev_hash != prev_hash:
            return {
                "valid": False,
                "checked_count": checked_count,
                "started_at": first_timestamp,
                "ended_at": log.timestamp,
                "first_failure": {
                    "log_id": str(log.id),
                    "timestamp": log.timestamp,
                    "reason": "prev_hash mismatch",
                },
                "verified_at": datetime.utcnow(),
            }

        if log.curr_hash != expected_hash:
            return {
                "valid": False,
                "checked_count": checked_count,
                "started_at": first_timestamp,
                "ended_at": log.timestamp,
                "first_failure": {
                    "log_id": str(log.id),
                    "timestamp": log.timestamp,
                    "reason": "curr_hash mismatch",
                },
                "verified_at": datetime.utcnow(),
            }

        prev_hash = log.curr_hash

    return {
        "valid": True,
        "checked_count": checked_count,
        "started_at": first_timestamp,
        "ended_at": last_timestamp,
        "first_failure": None,
        "verified_at": datetime.utcnow(),
    }


def get_audit_policy_controls() -> Dict[str, Any]:
    """Expose active audit retention/export/immutability controls."""

    return {
        "retention_days": security_config.AUDIT_RETENTION_DAYS,
        "export_max_records": security_config.AUDIT_EXPORT_MAX_RECORDS,
        "worm_append_only": security_config.AUDIT_WORM_APPEND_ONLY,
    }


def export_audit_logs(
    db: Session,
    *,
    user_id: Optional[UUID] = None,
    action: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    limit: int,
) -> List[AuditLog]:
    """Export audit logs under policy-bound query constraints."""

    query = db.query(AuditLog)

    if user_id:
        query = query.filter(AuditLog.user_id == user_id)
    if action:
        query = query.filter(AuditLog.action == action)
    if start_date:
        query = query.filter(AuditLog.timestamp >= start_date)
    if end_date:
        query = query.filter(AuditLog.timestamp <= end_date)

    return query.order_by(AuditLog.timestamp.desc()).limit(limit).all()
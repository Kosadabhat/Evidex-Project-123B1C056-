"""Audit logs API endpoints"""
import csv
import io
from fastapi import APIRouter, Depends, Query, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional, Literal
from datetime import datetime, timedelta
from uuid import UUID
from app.db.models import AuditLog
from app.schemas.audit import (
    AuditLogResponse,
    AuditChainVerificationResponse,
    AuditPolicyResponse,
    AuditExportResponse,
)
from app.core.security import get_db, require_role, CurrentUser
from app.services.audit import (
    verify_audit_log_chain,
    get_audit_policy_controls,
    export_audit_logs,
    log_audit_event,
)
from app.services.security_monitor import create_security_alert, Severity

router = APIRouter()

# Only admin and auditor can access audit logs
require_auditor_or_admin = require_role(["admin", "auditor", "compliance_officer"])

@router.get("/logs", response_model=List[AuditLogResponse])
def get_audit_logs(
    user_id: Optional[UUID] = Query(None, description="Filter by user ID"),
    action: Optional[str] = Query(None, description="Filter by action type"),
    start_date: Optional[datetime] = Query(None, description="Start date (UTC)"),
    end_date: Optional[datetime] = Query(None, description="End date (UTC)"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of results"),
    offset: int = Query(0, ge=0, description="Number of records to skip"),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor_or_admin)
):
    """
    Get audit logs with filtering and pagination - ADMIN/AUDITOR ONLY
    
    Read-only access to audit logs with support for filtering by:
    - user_id: Filter logs by specific user
    - action: Filter by action type (e.g., LOGIN_SUCCESS, USER_CREATED)
    - start_date/end_date: Filter by date range
    """
    
    policy = get_audit_policy_controls()
    retention_cutoff = datetime.utcnow() - timedelta(days=policy["retention_days"])

    if start_date and start_date < retention_cutoff:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"start_date exceeds audit retention policy of {policy['retention_days']} days",
        )

    effective_start = start_date or retention_cutoff

    # Build query
    query = db.query(AuditLog)
    
    # Apply filters
    if user_id:
        query = query.filter(AuditLog.user_id == user_id)
    
    if action:
        query = query.filter(AuditLog.action == action)
    
    query = query.filter(AuditLog.timestamp >= effective_start)
    
    if end_date:
        query = query.filter(AuditLog.timestamp <= end_date)
    
    # Order by timestamp descending (newest first)
    query = query.order_by(AuditLog.timestamp.desc())
    
    # Apply pagination
    logs = query.offset(offset).limit(limit).all()
    
    return logs


@router.get("/verify-chain", response_model=AuditChainVerificationResponse, status_code=status.HTTP_200_OK)
def verify_chain_integrity(
    start_date: Optional[datetime] = Query(None, description="Start date (UTC)"),
    end_date: Optional[datetime] = Query(None, description="End date (UTC)"),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor_or_admin),
):
    """Verify cryptographic chain integrity of audit logs and raise tamper alerts on failure."""

    result = verify_audit_log_chain(db=db, start_date=start_date, end_date=end_date)

    if not result["valid"]:
        first_failure = result.get("first_failure") or {}
        create_security_alert(
            db=db,
            alert_type="AUDIT_CHAIN_TAMPER",
            severity=Severity.CRITICAL,
            description=(
                "Audit chain integrity verification failed: "
                f"reason={first_failure.get('reason')}; log_id={first_failure.get('log_id')}"
            ),
            user_id=current_user.id,
        )
        log_audit_event(
            db=db,
            action="AUDIT_CHAIN_VERIFICATION_FAILED",
            user_id=current_user.id,
            resource_type="AUDIT_LOG",
            resource_id=first_failure.get("log_id"),
            details=f"reason={first_failure.get('reason')}",
        )
    else:
        log_audit_event(
            db=db,
            action="AUDIT_CHAIN_VERIFIED",
            user_id=current_user.id,
            resource_type="AUDIT_LOG",
            details=f"checked_count={result['checked_count']}",
        )

    return AuditChainVerificationResponse(**result)


@router.get("/policy", response_model=AuditPolicyResponse, status_code=status.HTTP_200_OK)
def get_audit_policy(
    current_user: CurrentUser = Depends(require_auditor_or_admin),
):
    """Return active audit retention and export controls."""

    return AuditPolicyResponse(**get_audit_policy_controls())


@router.get("/export", response_model=AuditExportResponse, status_code=status.HTTP_200_OK)
def export_logs(
    format: Literal["json", "csv"] = Query("json", description="Export format"),
    user_id: Optional[UUID] = Query(None, description="Filter by user ID"),
    action: Optional[str] = Query(None, description="Filter by action type"),
    start_date: Optional[datetime] = Query(None, description="Start date (UTC)"),
    end_date: Optional[datetime] = Query(None, description="End date (UTC)"),
    limit: int = Query(1000, ge=1, le=10000, description="Maximum records to export before policy cap"),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor_or_admin),
):
    """Export audit logs with policy-bound retention window and max-record controls."""

    policy = get_audit_policy_controls()
    retention_cutoff = datetime.utcnow() - timedelta(days=policy["retention_days"])

    if start_date and start_date < retention_cutoff:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"start_date exceeds audit retention policy of {policy['retention_days']} days",
        )

    effective_start = start_date or retention_cutoff
    effective_limit = min(limit, int(policy["export_max_records"]))

    logs = export_audit_logs(
        db=db,
        user_id=user_id,
        action=action,
        start_date=effective_start,
        end_date=end_date,
        limit=effective_limit,
    )

    payload_records = [AuditLogResponse.model_validate(log) for log in logs]

    csv_data = None
    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "id",
            "user_id",
            "action",
            "resource_type",
            "resource_id",
            "details",
            "ip_address",
            "user_agent",
            "timestamp",
            "prev_hash",
            "curr_hash",
        ])
        for record in payload_records:
            writer.writerow([
                str(record.id),
                str(record.user_id) if record.user_id else "",
                record.action,
                record.resource_type or "",
                record.resource_id or "",
                record.details or "",
                record.ip_address or "",
                record.user_agent or "",
                record.timestamp.isoformat(),
                record.prev_hash or "",
                record.curr_hash,
            ])
        csv_data = output.getvalue()

    log_audit_event(
        db=db,
        action="AUDIT_LOG_EXPORT",
        user_id=current_user.id,
        resource_type="AUDIT_LOG",
        details=f"format={format};count={len(payload_records)};limit={effective_limit}",
    )

    return AuditExportResponse(
        format=format,
        generated_at=datetime.utcnow(),
        retention_days=policy["retention_days"],
        max_export_records=policy["export_max_records"],
        exported_count=len(payload_records),
        records=payload_records,
        csv_data=csv_data,
    )

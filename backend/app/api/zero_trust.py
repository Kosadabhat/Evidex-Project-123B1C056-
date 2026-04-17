"""
Zero Trust Security API Endpoints

Phase 10: Zero Trust Security Hardening & System Maturity

Endpoints:
- Temporary privilege management
- Risk scoring visibility
- Security configuration
"""

import json

from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from typing import Optional, Dict, List
from uuid import UUID
from app.core.security import get_db, require_admin, CurrentUser
from app.services.privilege import (
    grant_temporary_privilege,
    revoke_temporary_privilege,
    list_active_privileges,
    get_privilege_history
)
from app.services.risk_scoring import (
    update_risk_score,
    get_high_risk_users,
    explain_risk_score,
    reset_risk_score,
    get_risk_policy,
    update_risk_policy,
)
from app.services.audit import log_audit_event, get_client_ip, get_user_agent
from app.core.config import security_config
from app.services.policy_management import (
    approve_policy_change_request,
    create_policy_change_request,
    get_active_policy,
    hydrate_runtime_policies,
    list_change_requests,
    list_policy_versions,
    reject_policy_change_request,
)
from app.services.hash_migration import (
    finalize_hash_migration,
    get_hash_migration_runtime_state,
    rollback_dual_hash_migration,
    run_hash_backfill_batch,
    start_dual_hash_migration,
)
from app.schemas.zero_trust import (
    PrivilegeGrantRequest,
    PrivilegeResponse,
    ActivePrivilegesResponse,
    RiskScoreExplanation,
    RiskPolicyResponse,
    RiskPolicyUpdateRequest,
    PolicyApprovalResponse,
    PolicyChangeRequestCreate,
    PolicyChangeRequestResponse,
    PolicyChangeReviewRequest,
    PolicyVersionResponse,
    SecurityPolicySnapshotResponse,
    HashMigrationBackfillRequest,
    HashMigrationBackfillResponse,
    HashMigrationStartRequest,
    HashMigrationStatusResponse,
)

router = APIRouter()


def _serialize_change_request(record) -> PolicyChangeRequestResponse:
    return PolicyChangeRequestResponse(
        id=record.id,
        policy_name=record.policy_name,
        proposed_payload={k: float(v) for k, v in json.loads(record.proposed_payload).items()},
        reason=record.reason,
        status=record.status,
        requested_by=record.requested_by,
        requested_at=record.requested_at,
        reviewed_by=record.reviewed_by,
        reviewed_at=record.reviewed_at,
        review_note=record.review_note,
    )


def _serialize_version(record) -> PolicyVersionResponse:
    return PolicyVersionResponse(
        id=record.id,
        policy_name=record.policy_name,
        version_number=record.version_number,
        payload={k: float(v) for k, v in json.loads(record.policy_payload).items()},
        change_request_id=record.change_request_id,
        approved_by=record.approved_by,
        approved_at=record.approved_at,
        approval_note=record.approval_note,
    )

# ============================================================================
# PRIVILEGE ELEVATION ENDPOINTS
# ============================================================================

@router.post("/privileges/grant", response_model=PrivilegeResponse, status_code=status.HTTP_201_CREATED)
async def grant_privilege(
    request_data: PrivilegeGrantRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Grant temporary elevated privilege - ADMIN ONLY
    
    Zero Trust Principle: Just-in-time access with automatic expiration.
    
    Process:
    1. Validate admin has permission to grant
    2. Validate target user exists and role is eligible
    3. Create time-bound privilege grant
    4. Log audit events for both granter and grantee
    
    Security:
    - Admin-only operation
    - Time-limited (5-60 minutes)
    - Automatic expiration
    - Full audit trail
    - Cannot grant to already elevated users
    
    Args:
        target_user_id: User receiving privilege
        elevated_role: TEMP_ADMIN, TEMP_AUDITOR, TEMP_INVESTIGATOR
        duration_minutes: 5-60 minutes
        reason: Why privilege is being granted
    """
    
    # Grant privilege
    privilege = grant_temporary_privilege(
        db=db,
        target_user_id=request_data.target_user_id,
        elevated_role=request_data.elevated_role,
        granted_by_user_id=current_user.id,
        duration_minutes=request_data.duration_minutes,
        reason=request_data.reason
    )
    
    # Additional audit log at API level
    log_audit_event(
        db=db,
        action="PRIVILEGE_GRANT_API_CALL",
        user_id=current_user.id,
        resource_type="TEMPORARY_PRIVILEGE",
        resource_id=str(privilege.id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return privilege

@router.post("/privileges/{privilege_id}/revoke", response_model=PrivilegeResponse, status_code=status.HTTP_200_OK)
async def revoke_privilege(
    privilege_id: UUID,
    reason: Optional[str] = None,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Revoke temporary privilege before expiration - ADMIN ONLY
    
    Zero Trust Principle: Explicit revocation with audit trail.
    
    Security:
    - Admin-only operation
    - Full audit trail
    - Cannot revoke already expired privileges
    """
    
    # Revoke privilege
    privilege = revoke_temporary_privilege(
        db=db,
        privilege_id=privilege_id,
        revoked_by_user_id=current_user.id,
        reason=reason
    )
    
    # Additional audit log at API level
    log_audit_event(
        db=db,
        action="PRIVILEGE_REVOKE_API_CALL",
        user_id=current_user.id,
        resource_type="TEMPORARY_PRIVILEGE",
        resource_id=str(privilege_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return privilege

@router.get("/privileges/active", response_model=ActivePrivilegesResponse, status_code=status.HTTP_200_OK)
async def get_active_privileges(
    user_id: Optional[UUID] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    List active temporary privileges - ADMIN ONLY
    
    Zero Trust Principle: Visibility into temporary access grants.
    
    Args:
        user_id: Optional - filter by user
    
    Returns:
        List of all active (non-revoked, non-expired) privileges
    """
    
    privileges = list_active_privileges(db, user_id)
    
    return ActivePrivilegesResponse(
        count=len(privileges),
        privileges=privileges
    )

@router.get("/privileges/history/{user_id}", response_model=List[PrivilegeResponse], status_code=status.HTTP_200_OK)
async def get_user_privilege_history(
    user_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Get privilege history for user - ADMIN ONLY
    
    Zero Trust Principle: Full audit trail of privilege grants.
    
    Returns:
        List of all privilege grants for user (active and expired)
    """
    
    history = get_privilege_history(db, user_id)
    return history

# ============================================================================
# RISK SCORING ENDPOINTS
# ============================================================================

@router.get("/risk-score/policy", response_model=RiskPolicyResponse, status_code=status.HTTP_200_OK)
async def get_runtime_risk_policy(
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Get active insider-risk policy configuration (admin only)."""

    return RiskPolicyResponse(policy=get_risk_policy(), changed_keys=[])


@router.patch("/risk-score/policy", response_model=RiskPolicyResponse, status_code=status.HTTP_200_OK)
async def patch_runtime_risk_policy(
    payload: RiskPolicyUpdateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Patch insider-risk thresholds/weights at runtime (admin only)."""

    try:
        updated_policy = update_risk_policy(payload.updates)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    log_audit_event(
        db=db,
        action="RISK_POLICY_UPDATED",
        user_id=current_user.id,
        resource_type="RISK_SCORE_POLICY",
        resource_id="runtime",
        details=f"changed_keys={','.join(sorted(payload.updates.keys()))}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return RiskPolicyResponse(policy=updated_policy, changed_keys=sorted(payload.updates.keys()))

@router.get("/risk-score/{user_id}", response_model=RiskScoreExplanation, status_code=status.HTTP_200_OK)
async def get_user_risk_score(
    user_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Get risk score for user - ADMIN ONLY
    
    Zero Trust Principle: Continuous behavioral verification.
    
    Returns:
        Detailed risk score with explanation
    """
    
    # Update risk score before returning
    update_risk_score(db, user_id)
    
    # Get explanation
    explanation = explain_risk_score(db, user_id)
    
    return explanation

@router.post("/risk-score/{user_id}/update", response_model=RiskScoreExplanation, status_code=status.HTTP_200_OK)
async def recalculate_user_risk_score(
    user_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Manually recalculate risk score - ADMIN ONLY
    
    Zero Trust Principle: On-demand risk assessment.
    """
    
    # Recalculate risk score
    update_risk_score(db, user_id)
    
    # Get explanation
    explanation = explain_risk_score(db, user_id)
    
    return explanation

@router.post("/risk-score/{user_id}/reset", response_model=RiskScoreExplanation, status_code=status.HTTP_200_OK)
async def reset_user_risk_score(
    user_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Reset user risk score - ADMIN ONLY
    
    Use case: After investigation or false positive
    
    Zero Trust Principle: Explicit reset with audit trail.
    """
    
    # Reset risk score
    reset_risk_score(db, user_id, current_user.id)
    
    # Log audit event
    log_audit_event(
        db=db,
        action="RISK_SCORE_RESET_API_CALL",
        user_id=current_user.id,
        resource_type="RISK_SCORE",
        resource_id=str(user_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    # Get explanation
    explanation = explain_risk_score(db, user_id)
    
    return explanation

@router.get("/risk-score/users/high-risk", response_model=List[RiskScoreExplanation], status_code=status.HTTP_200_OK)
async def get_high_risk_users_list(
    threshold: Optional[float] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Get all users with high risk scores - ADMIN ONLY
    
    Zero Trust Principle: Proactive insider threat detection.
    
    Args:
        threshold: Minimum risk score (default: policy medium threshold)
    
    Returns:
        List of high-risk users with explanations
    """
    
    high_risk = get_high_risk_users(db, threshold)
    
    # Get explanations for each
    explanations = []
    for risk_score in high_risk:
        explanation = explain_risk_score(db, risk_score.user_id)
        explanations.append(explanation)
    
    return explanations

# ============================================================================
# SECURITY CONFIGURATION ENDPOINTS
# ============================================================================

@router.get("/config", response_model=Dict, status_code=status.HTTP_200_OK)
async def get_security_config(
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Get security configuration - ADMIN ONLY
    
    Zero Trust Principle: Transparency in security controls.
    
    Returns:
        Current security configuration including:
        - Hash algorithms
        - Retention policies
        - Zero trust settings
        - Risk scoring thresholds
    """
    
    return security_config.to_dict()


# ============================================================================
# HASH MIGRATION ORCHESTRATION ENDPOINTS (MODULE 16)
# ============================================================================

@router.get("/hash-migration/status", response_model=HashMigrationStatusResponse, status_code=status.HTTP_200_OK)
async def get_hash_migration_status(
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Get runtime status of dual-hash migration orchestration."""

    return HashMigrationStatusResponse(**get_hash_migration_runtime_state(db))


@router.post("/hash-migration/start", response_model=HashMigrationStatusResponse, status_code=status.HTTP_200_OK)
async def start_hash_migration(
    payload: HashMigrationStartRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Enable dual-hash mode with selected migration algorithm."""

    try:
        state = start_dual_hash_migration(db, payload.migration_algorithm)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    log_audit_event(
        db=db,
        action="HASH_MIGRATION_STARTED",
        user_id=current_user.id,
        resource_type="HASH_MIGRATION",
        resource_id=state["migration_algorithm"],
        details=(
            f"current={state['current_algorithm']};"
            f"migration={state['migration_algorithm']};enabled={state['enabled']}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return HashMigrationStatusResponse(**state)


@router.post("/hash-migration/backfill", response_model=HashMigrationBackfillResponse, status_code=status.HTTP_200_OK)
async def backfill_hash_migration(
    payload: HashMigrationBackfillRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Backfill secondary migration hashes for existing evidence."""

    try:
        result = run_hash_backfill_batch(
            db,
            limit=payload.limit,
            actor_user_id=current_user.id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    log_audit_event(
        db=db,
        action="HASH_MIGRATION_BACKFILL",
        user_id=current_user.id,
        resource_type="HASH_MIGRATION",
        resource_id=result["status"]["migration_algorithm"],
        details=(
            f"processed={result['processed']};stored={result['stored']};failed={result['failed']};"
            f"pending={result['status']['pending_evidence']}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return HashMigrationBackfillResponse(
        processed=result["processed"],
        stored=result["stored"],
        failed=result["failed"],
        errors=result["errors"],
        status=HashMigrationStatusResponse(**result["status"]),
    )


@router.post("/hash-migration/finalize", response_model=HashMigrationStatusResponse, status_code=status.HTTP_200_OK)
async def finalize_hash_migration_endpoint(
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Finalize migration by promoting migration algorithm to active and disabling dual mode."""

    try:
        state = finalize_hash_migration(db)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    log_audit_event(
        db=db,
        action="HASH_MIGRATION_FINALIZED",
        user_id=current_user.id,
        resource_type="HASH_MIGRATION",
        resource_id=state["current_algorithm"],
        details=(
            f"current={state['current_algorithm']};"
            f"migration={state['migration_algorithm']};enabled={state['enabled']}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return HashMigrationStatusResponse(**state)


@router.post("/hash-migration/rollback", response_model=HashMigrationStatusResponse, status_code=status.HTTP_200_OK)
async def rollback_hash_migration_endpoint(
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Disable dual-hash mode and keep current algorithm unchanged."""

    state = rollback_dual_hash_migration(db)

    log_audit_event(
        db=db,
        action="HASH_MIGRATION_ROLLED_BACK",
        user_id=current_user.id,
        resource_type="HASH_MIGRATION",
        resource_id=state["migration_algorithm"],
        details=(
            f"current={state['current_algorithm']};"
            f"migration={state['migration_algorithm']};enabled={state['enabled']}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return HashMigrationStatusResponse(**state)


# ============================================================================
# SYSTEM POLICY GOVERNANCE ENDPOINTS (MODULE 16)
# ============================================================================

@router.get("/policies/{policy_name}", response_model=SecurityPolicySnapshotResponse, status_code=status.HTTP_200_OK)
async def get_policy_snapshot(
    policy_name: str,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Get active policy snapshot (approved version or defaults)."""

    hydrate_runtime_policies(db)
    snapshot = get_active_policy(db, policy_name)
    return SecurityPolicySnapshotResponse(**snapshot)


@router.get("/policies/{policy_name}/versions", response_model=List[PolicyVersionResponse], status_code=status.HTTP_200_OK)
async def list_policy_versions_endpoint(
    policy_name: str,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """List approved version history for a managed policy."""

    hydrate_runtime_policies(db)
    versions = list_policy_versions(db, policy_name)
    return [_serialize_version(item) for item in versions]


@router.get("/policies/{policy_name}/change-requests", response_model=List[PolicyChangeRequestResponse], status_code=status.HTTP_200_OK)
async def list_policy_change_requests_endpoint(
    policy_name: str,
    status_filter: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """List policy change requests for review and audit."""

    requests = list_change_requests(db, policy_name, status_filter=status_filter)
    return [_serialize_change_request(item) for item in requests]


@router.post("/policies/{policy_name}/change-requests", response_model=PolicyChangeRequestResponse, status_code=status.HTTP_201_CREATED)
async def create_policy_change_request_endpoint(
    policy_name: str,
    payload: PolicyChangeRequestCreate,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Create pending policy change request requiring admin peer approval."""

    request_record = create_policy_change_request(
        db,
        policy_name=policy_name,
        requested_by=current_user.id,
        updates=payload.updates,
        reason=payload.reason,
    )

    log_audit_event(
        db=db,
        action="SECURITY_POLICY_CHANGE_REQUEST_CREATED",
        user_id=current_user.id,
        resource_type="SECURITY_POLICY_CHANGE_REQUEST",
        resource_id=str(request_record.id),
        details=f"policy_name={request_record.policy_name}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _serialize_change_request(request_record)


@router.post("/policies/change-requests/{change_request_id}/approve", response_model=PolicyApprovalResponse, status_code=status.HTTP_200_OK)
async def approve_policy_change_request_endpoint(
    change_request_id: UUID,
    payload: PolicyChangeReviewRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Approve pending request and create immutable policy version."""

    result = approve_policy_change_request(
        db,
        request_id=change_request_id,
        reviewed_by=current_user.id,
        review_note=payload.review_note,
    )

    log_audit_event(
        db=db,
        action="SECURITY_POLICY_CHANGE_REQUEST_APPROVED",
        user_id=current_user.id,
        resource_type="SECURITY_POLICY_CHANGE_REQUEST",
        resource_id=str(change_request_id),
        details=f"policy_name={result['request'].policy_name}; version={result['version'].version_number}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return PolicyApprovalResponse(
        request=_serialize_change_request(result["request"]),
        version=_serialize_version(result["version"]),
        applied_payload=result["payload"],
    )


@router.post("/policies/change-requests/{change_request_id}/reject", response_model=PolicyChangeRequestResponse, status_code=status.HTTP_200_OK)
async def reject_policy_change_request_endpoint(
    change_request_id: UUID,
    payload: PolicyChangeReviewRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Reject pending policy change request with review note."""

    request_record = reject_policy_change_request(
        db,
        request_id=change_request_id,
        reviewed_by=current_user.id,
        review_note=payload.review_note,
    )

    log_audit_event(
        db=db,
        action="SECURITY_POLICY_CHANGE_REQUEST_REJECTED",
        user_id=current_user.id,
        resource_type="SECURITY_POLICY_CHANGE_REQUEST",
        resource_id=str(change_request_id),
        details=f"policy_name={request_record.policy_name}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _serialize_change_request(request_record)

from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from typing import Optional
from uuid import UUID
from app.db.models import User, TokenRevocation
from app.schemas.auth import (
    LoginRequest,
    TokenResponse,
    RefreshTokenRequest,
    LogoutRequest,
    MfaCodeRequest,
    MfaSetupResponse,
    MfaStatusResponse,
    MfaBackupCodesResponse,
    AdminMfaRecoveryRequest,
    AdminMfaRecoveryResponse,
    ChangePasswordRequest,
    ChangePasswordResponse,
)
from app.core.security import (
    verify_password,
    hash_password,
    enforce_password_policy,
    create_access_token,
    create_refresh_token,
    decode_access_token,
    hash_session_token,
    get_db,
    get_current_user,
    CurrentUser,
    security,
    require_admin,
)
from app.services.audit import log_audit_event, get_client_ip, get_user_agent
from app.services.security_monitor import detect_brute_force, is_account_locked
from app.services.zero_trust import record_authentication
from app.services.mfa import (
    create_or_rotate_mfa_secret,
    build_provisioning_uri,
    is_mfa_enabled,
    enable_mfa,
    verify_enabled_mfa,
    disable_mfa,
    get_mfa_credential,
)
from app.services.mfa_recovery import (
    regenerate_backup_codes,
    verify_and_consume_backup_code,
    admin_reset_user_mfa,
)
from app.services.session_revocation import revoke_token, revoke_all_sessions
from app.services.password_history import (
    bootstrap_password_history,
    is_password_reused,
    password_rotation_due,
    record_password_history,
    PASSWORD_ROTATION_DAYS,
)

router = APIRouter()

@router.post("/login", response_model=TokenResponse)
def login(credentials: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """Login endpoint - authenticate user and return JWT token - PUBLIC"""
    
    # Find user by username
    user = db.query(User).filter(User.username == credentials.username).first()
    
    if not user:
        # Log failed login attempt
        log_audit_event(
            db=db,
            action="LOGIN_FAILED",
            resource_type="AUTH",
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request)
        )
        # Check for brute force attack
        detect_brute_force(db, username=credentials.username, ip_address=get_client_ip(request))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Enforce temporary account lockout after brute-force detection
    locked, remaining_minutes = is_account_locked(db, user.id)
    if locked:
        log_audit_event(
            db=db,
            action="LOGIN_BLOCKED_LOCKOUT",
            user_id=user.id,
            resource_type="AUTH",
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            details=f"Blocked by lockout policy. Remaining={remaining_minutes}m",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account temporarily locked due to repeated failed attempts. Try again in {remaining_minutes} minute(s).",
        )
    
    # Verify password
    if not verify_password(credentials.password, user.password_hash):
        # Log failed login attempt with user_id
        log_audit_event(
            db=db,
            action="LOGIN_FAILED",
            user_id=user.id,
            resource_type="AUTH",
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request)
        )
        # Check for brute force attack
        detect_brute_force(db, username=credentials.username, ip_address=get_client_ip(request))

        locked, remaining_minutes = is_account_locked(db, user.id)
        if locked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account temporarily locked due to repeated failed attempts. Try again in {remaining_minutes} minute(s).",
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Check if user is active
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    # Seed history for legacy accounts and enforce password rotation window.
    bootstrap_password_history(db, user.id, user.password_hash)
    if password_rotation_due(db, user.id):
        log_audit_event(
            db=db,
            action="LOGIN_BLOCKED_PASSWORD_ROTATION",
            user_id=user.id,
            resource_type="AUTH",
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password rotation required. Please change your password.",
        )

    # If MFA is enabled, valid TOTP code is required in login request.
    if is_mfa_enabled(db, user.id):
        if not credentials.mfa_code:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA code required",
                headers={"WWW-Authenticate": "Bearer"},
            )

        mfa_code = credentials.mfa_code.strip()
        totp_valid = verify_enabled_mfa(db, user.id, mfa_code)
        backup_valid = False
        if not totp_valid:
            backup_valid = verify_and_consume_backup_code(db, user.id, mfa_code)

        if not (totp_valid or backup_valid):
            log_audit_event(
                db=db,
                action="LOGIN_FAILED_MFA",
                user_id=user.id,
                resource_type="AUTH",
                ip_address=get_client_ip(request),
                user_agent=get_user_agent(request),
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid MFA code",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if backup_valid:
            log_audit_event(
                db=db,
                action="LOGIN_WITH_BACKUP_CODE",
                user_id=user.id,
                resource_type="AUTH",
                ip_address=get_client_ip(request),
                user_agent=get_user_agent(request),
            )
    
    # Create JWT token with user id and role in payload
    access_token = create_access_token(
        data={"sub": str(user.id), "role": user.role}
    )
    refresh_token = create_refresh_token(
        data={"sub": str(user.id), "role": user.role}
    )
    
    # Phase 10: Record authentication session for zero trust re-auth
    record_authentication(
        db=db,
        user_id=user.id,
        session_token=access_token,
        fresh=True,  # Password was entered
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request)
    )
    
    # Note: Successful login is logged by middleware
    
    return TokenResponse(access_token=access_token, refresh_token=refresh_token, token_type="bearer")


@router.post("/refresh", response_model=TokenResponse)
def refresh_access_token(
    payload: RefreshTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Rotate refresh token and issue a fresh access token."""

    token_payload = decode_access_token(payload.refresh_token)

    if token_payload.get("typ") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_hash = hash_session_token(payload.refresh_token)

    if db.query(TokenRevocation).filter(TokenRevocation.token_hash == token_hash).first():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token already rotated or revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id_raw = token_payload.get("sub")
    if not user_id_raw:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        user_id = UUID(user_id_raw)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # One-time-use rotation: invalidate presented refresh token.
    revoke_token(
        db=db,
        user_id=user.id,
        token=payload.refresh_token,
        reason="REFRESH_ROTATED",
    )

    access_token = create_access_token(data={"sub": str(user.id), "role": user.role})
    refresh_token = create_refresh_token(data={"sub": str(user.id), "role": user.role})

    record_authentication(
        db=db,
        user_id=user.id,
        session_token=access_token,
        fresh=False,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    log_audit_event(
        db=db,
        action="TOKEN_REFRESHED",
        user_id=user.id,
        resource_type="AUTH",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    return TokenResponse(access_token=access_token, refresh_token=refresh_token, token_type="bearer")


@router.post("/password/change", response_model=ChangePasswordResponse)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    user = db.query(User).filter(User.id == current_user.id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect",
        )

    if payload.new_password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password confirmation does not match",
        )

    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from current password",
        )

    enforce_password_policy(payload.new_password, username=user.username, email=user.email)

    if is_password_reused(db, user.id, payload.new_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot reuse your recent passwords",
        )

    user.password_hash = hash_password(payload.new_password)
    record_password_history(db, user.id, user.password_hash, commit=False)
    db.commit()

    log_audit_event(
        db=db,
        action="PASSWORD_CHANGED",
        user_id=user.id,
        resource_type="AUTH",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    return ChangePasswordResponse(
        message="Password updated successfully",
        rotation_window_days=PASSWORD_ROTATION_DAYS,
    )


@router.get("/mfa/status", response_model=MfaStatusResponse)
def mfa_status(
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    credential = get_mfa_credential(db, current_user.id)
    return MfaStatusResponse(
        configured=credential is not None,
        enabled=bool(credential and credential.enabled),
    )


@router.post("/mfa/setup", response_model=MfaSetupResponse)
def mfa_setup(
    force_rotate: bool = False,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    existing = get_mfa_credential(db, current_user.id)

    if existing and existing.enabled and not force_rotate:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="MFA is already enabled. Pass force_rotate=true to regenerate setup secret.",
        )

    credential = create_or_rotate_mfa_secret(db, current_user.id)
    provisioning_uri = build_provisioning_uri(
        secret=credential.secret,
        username=current_user.username,
        issuer="EVIDEX",
    )

    log_audit_event(
        db=db,
        action="MFA_SETUP_GENERATED",
        user_id=current_user.id,
        resource_type="AUTH",
    )

    return MfaSetupResponse(
        secret=credential.secret,
        provisioning_uri=provisioning_uri,
        enabled=credential.enabled,
    )


@router.post("/mfa/enable", response_model=MfaStatusResponse)
def mfa_enable(
    request_data: MfaCodeRequest,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    credential = enable_mfa(db, current_user.id, request_data.code)

    log_audit_event(
        db=db,
        action="MFA_ENABLED",
        user_id=current_user.id,
        resource_type="AUTH",
    )

    return MfaStatusResponse(configured=True, enabled=credential.enabled)


@router.post("/mfa/verify", response_model=MfaStatusResponse)
def mfa_verify(
    request_data: MfaCodeRequest,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    valid = verify_enabled_mfa(db, current_user.id, request_data.code)
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )

    return MfaStatusResponse(configured=True, enabled=True)


@router.post("/mfa/disable", response_model=MfaStatusResponse)
def mfa_disable(
    request_data: MfaCodeRequest,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    # Confirm user has possession of current MFA factor before disabling.
    code = request_data.code.strip()
    if not verify_enabled_mfa(db, current_user.id, code) and not verify_and_consume_backup_code(db, current_user.id, code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )

    disable_mfa(db, current_user.id)

    log_audit_event(
        db=db,
        action="MFA_DISABLED",
        user_id=current_user.id,
        resource_type="AUTH",
    )

    return MfaStatusResponse(configured=True, enabled=False)


@router.post("/mfa/backup-codes/generate", response_model=MfaBackupCodesResponse)
def mfa_generate_backup_codes(
    request_data: MfaCodeRequest,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    if not is_mfa_enabled(db, current_user.id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enable MFA before generating backup codes.",
        )

    if not verify_enabled_mfa(db, current_user.id, request_data.code.strip()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )

    codes = regenerate_backup_codes(db, current_user.id, count=8)
    log_audit_event(
        db=db,
        action="MFA_BACKUP_CODES_GENERATED",
        user_id=current_user.id,
        resource_type="AUTH",
    )

    return MfaBackupCodesResponse(codes=codes, count=len(codes))


@router.post("/mfa/admin-recover/{target_user_id}", response_model=AdminMfaRecoveryResponse)
def mfa_admin_recover_user(
    target_user_id: UUID,
    request_data: AdminMfaRecoveryRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    target_user = db.query(User).filter(User.id == target_user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found",
        )

    mfa_was_enabled, backup_codes_cleared = admin_reset_user_mfa(db, target_user_id)
    sessions_revoked = False

    if request_data.revoke_all_sessions:
        revoke_all_sessions(db, target_user_id)
        sessions_revoked = True

    log_audit_event(
        db=db,
        action="MFA_ADMIN_RECOVERY",
        user_id=current_user.id,
        resource_type="AUTH",
        resource_id=str(target_user_id),
        details=f"Reason: {request_data.reason}; sessions_revoked={sessions_revoked}; backup_codes_cleared={backup_codes_cleared}",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    return AdminMfaRecoveryResponse(
        target_user_id=str(target_user_id),
        mfa_was_enabled=mfa_was_enabled,
        backup_codes_cleared=backup_codes_cleared,
        sessions_revoked=sessions_revoked,
        reason=request_data.reason,
    )


@router.post("/logout", status_code=status.HTTP_200_OK)
def logout_current_session(
    request: Request,
    payload: Optional[LogoutRequest] = None,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    revoke_token(
        db=db,
        user_id=current_user.id,
        token=credentials.credentials,
        reason="USER_LOGOUT",
    )

    if payload and payload.refresh_token:
        revoke_token(
            db=db,
            user_id=current_user.id,
            token=payload.refresh_token,
            reason="USER_LOGOUT_REFRESH",
        )

    log_audit_event(
        db=db,
        action="LOGOUT",
        user_id=current_user.id,
        resource_type="AUTH",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    return {"message": "Session logged out"}


@router.post("/logout-all", status_code=status.HTTP_200_OK)
def logout_all_sessions(
    request: Request,
    payload: Optional[LogoutRequest] = None,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    revoke_token(
        db=db,
        user_id=current_user.id,
        token=credentials.credentials,
        reason="USER_LOGOUT_ALL_CURRENT",
    )
    if payload and payload.refresh_token:
        revoke_token(
            db=db,
            user_id=current_user.id,
            token=payload.refresh_token,
            reason="USER_LOGOUT_ALL_REFRESH",
        )
    policy = revoke_all_sessions(db, current_user.id)

    log_audit_event(
        db=db,
        action="LOGOUT_ALL",
        user_id=current_user.id,
        resource_type="AUTH",
        details=f"Revoke-before set to {policy.revoke_before.isoformat()}",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    return {"message": "All sessions revoked"}
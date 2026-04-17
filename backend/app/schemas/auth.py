from pydantic import BaseModel, Field
from typing import Optional, List

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3)
    password: str = Field(..., min_length=8)
    mfa_code: Optional[str] = Field(default=None, min_length=6, max_length=8)

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(..., min_length=20)


class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = Field(default=None, min_length=20)


class MfaCodeRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=8)


class MfaSetupResponse(BaseModel):
    secret: str
    provisioning_uri: str
    enabled: bool


class MfaStatusResponse(BaseModel):
    configured: bool
    enabled: bool


class MfaBackupCodesResponse(BaseModel):
    codes: List[str]
    count: int


class AdminMfaRecoveryRequest(BaseModel):
    reason: str = Field(..., min_length=8, max_length=300)
    revoke_all_sessions: bool = True


class AdminMfaRecoveryResponse(BaseModel):
    target_user_id: str
    mfa_was_enabled: bool
    backup_codes_cleared: int
    sessions_revoked: bool
    reason: str


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=8)
    new_password: str = Field(..., min_length=12)
    confirm_password: str = Field(..., min_length=12)


class ChangePasswordResponse(BaseModel):
    message: str
    rotation_window_days: int
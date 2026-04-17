from passlib.context import CryptContext
from jose import jwt, JWTError
from datetime import datetime, timedelta, timezone
from typing import Optional, List
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from uuid import UUID
import os
import hashlib
from app.utils.password_policy import password_policy_error

# Security configuration
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-secret-DO-NOT-USE-IN-PROD")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()

# Password hashing
def hash_password(password: str) -> str:
    """Hash a password using bcrypt"""
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash"""
    return pwd_context.verify(plain_password, hashed_password)


def enforce_password_policy(password: str, username: Optional[str] = None, email: Optional[str] = None) -> None:
    """Raise HTTP 400 if password does not meet minimum policy requirements."""

    error = password_policy_error(password, username=username, email=email)
    if error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=error,
        )


def hash_session_token(token: str) -> str:
    """Hash raw JWT token for safe storage/comparison in revocation records."""
    return hashlib.sha256(token.encode()).hexdigest()


def _coerce_datetime(value) -> Optional[datetime]:
    if value is None:
        return None

    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    if isinstance(value, (int, float)):
        return datetime.utcfromtimestamp(value)

    return None

# JWT token creation
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create JWT access token"""
    to_encode = data.copy()
    
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire, "iat": datetime.utcnow(), "typ": "access"})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def create_refresh_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create JWT refresh token used for access-token rotation."""
    to_encode = data.copy()

    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)

    to_encode.update({"exp": expire, "iat": datetime.utcnow(), "typ": "refresh"})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

# JWT token validation
def decode_access_token(token: str) -> dict:
    """Decode and validate JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

# Current user models
class CurrentUser:
    """Current authenticated user model"""
    def __init__(self, id: UUID, username: str, email: str, role: str):
        self.id = id
        self.username = username
        self.email = email
        self.role = role

# Dependencies
def get_db():
    """Dependency to get database session"""
    from app.db.session import SessionLocal
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
) -> CurrentUser:
    """Extract and validate JWT token, return current user"""
    from app.db.models import User, TokenRevocation, UserSessionPolicy
    
    token = credentials.credentials
    
    # Decode token
    payload = decode_access_token(token)
    
    # Extract user_id and role
    user_id_str: str = payload.get("sub")
    role: str = payload.get("role")
    
    if user_id_str is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Convert string UUID to UUID object
    try:
        user_id = UUID(user_id_str)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user ID in token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Load user from database
    user = db.query(User).filter(User.id == user_id).first()
    
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Inactive user",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Explicit logout token revocation check
    token_hash = hash_session_token(token)
    revoked_token = db.query(TokenRevocation).filter(TokenRevocation.token_hash == token_hash).first()
    if revoked_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session revoked. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Revoke-all policy check (invalidate tokens issued before policy cutoff)
    session_policy = db.query(UserSessionPolicy).filter(UserSessionPolicy.user_id == user_id).first()
    if session_policy:
        token_issued_at = _coerce_datetime(payload.get("iat"))
        if token_issued_at is None or token_issued_at <= session_policy.revoke_before:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session revoked by security policy. Please log in again.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    
    return CurrentUser(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role
    )

# Role-based access control (RBAC)
def require_role(allowed_roles: List[str]):
    """Factory function to create role-based dependency"""
    def role_checker(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions"
            )
        return current_user
    return role_checker

def require_admin(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    """Require admin role"""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    return current_user

def require_investigator(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    """Require investigator role (or admin)"""
    if current_user.role not in ["admin", "investigator"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Investigator access required"
        )
    return current_user

def require_auditor(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    """Require auditor role (or admin)"""
    if current_user.role not in ["admin", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Auditor access required"
        )
    return current_user
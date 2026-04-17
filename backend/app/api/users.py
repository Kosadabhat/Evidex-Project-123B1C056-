from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List
from app.db.models import User
from app.schemas.user import UserCreate, UserResponse, CurrentUserResponse
from app.core.security import (
    hash_password,
    enforce_password_policy,
    get_db,
    get_current_user,
    require_admin,
    CurrentUser
)
from app.services.password_history import record_password_history

ALLOWED_REGISTRATION_ROLES = {"admin", "investigator", "auditor", "compliance_officer", "user"}

router = APIRouter()

# PUBLIC ROUTES

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(user_data: UserCreate, db: Session = Depends(get_db)):
    """Register a new user - PUBLIC"""
    
    # Check if username already exists
    existing_user = db.query(User).filter(User.username == user_data.username).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already exists"
        )
    
    # Check if email already exists
    existing_email = db.query(User).filter(User.email == user_data.email).first()
    if existing_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already exists"
        )

    normalized_role = user_data.role.strip().lower()
    if normalized_role not in ALLOWED_REGISTRATION_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported role"
        )
    
    # Hash the password
    enforce_password_policy(user_data.password, username=user_data.username, email=user_data.email)
    password_hash = hash_password(user_data.password)
    
    # Create new user
    new_user = User(
        username=user_data.username,
        email=user_data.email,
        password_hash=password_hash,
        role=normalized_role
    )
    
    db.add(new_user)
    db.flush()
    record_password_history(db, new_user.id, password_hash, commit=False)
    db.commit()
    db.refresh(new_user)
    
    return new_user

# PROTECTED ROUTES

@router.get("/me", response_model=CurrentUserResponse)
def get_current_user_info(current_user: CurrentUser = Depends(get_current_user)):
    """Get current authenticated user information - PROTECTED"""
    return CurrentUserResponse(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        role=current_user.role
    )

@router.get("/all", response_model=List[UserResponse])
def get_all_users(
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Get all users - ADMIN ONLY"""
    users = db.query(User).all()
    return users
from pydantic import BaseModel, EmailStr, Field
from datetime import datetime
from uuid import UUID

class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(..., min_length=12)
    role: str = Field(default="user")

class UserResponse(BaseModel):
    id: UUID
    username: str
    email: str
    role: str
    created_at: datetime
    
    class Config:
        from_attributes = True

class CurrentUserResponse(BaseModel):
    """Response model for current user (includes email)"""
    id: UUID
    username: str
    email: str
    role: str
    
    class Config:
        from_attributes = True
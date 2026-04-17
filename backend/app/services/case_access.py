"""Case access control service"""
from uuid import UUID
from sqlalchemy.orm import Session
from fastapi import HTTPException, status, Depends
from app.db.models import Case, CaseAssignment
from app.core.security import CurrentUser, get_current_user, get_db

def check_case_access(
    case_id: UUID,
    current_user: CurrentUser,
    db: Session,
    write_access: bool = False
) -> bool:
    """
    Check if user has access to a specific case
    
    Access Rules:
    - ADMIN: Full access to all cases (read + write)
    - INVESTIGATOR: Access only to assigned cases (read + write)
    - AUDITOR: Read-only access to all cases
    - COMPLIANCE_OFFICER: Read-only access to all cases
    - USER: No access
    
    Args:
        case_id: UUID of the case
        current_user: Current authenticated user
        db: Database session
        write_access: If True, check for write permissions
    
    Returns:
        bool: True if access granted
    
    Raises:
        HTTPException: 403 if access denied
    """
    role = current_user.role.lower()
    
    # Admin has full access to all cases
    if role == "admin":
        return True
    
    # Auditor/compliance officer has read-only access to all cases
    if role in ["auditor", "compliance_officer"]:
        if write_access:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Read-only roles cannot modify cases"
            )
        return True
    
    # Investigator needs to be assigned to the case
    if role == "investigator":
        assignment = db.query(CaseAssignment).filter(
            CaseAssignment.case_id == case_id,
            CaseAssignment.investigator_id == current_user.id
        ).first()
        
        if not assignment:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not assigned to this case"
            )
        return True
    
    # All other roles have no access
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="You do not have permission to access cases"
    )

async def require_case_access(
    case_id: UUID,
    write_access: bool = False,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
) -> CurrentUser:
    """
    Dependency to enforce case-level access control
    
    Usage in endpoints:
    ```python
    @router.get("/cases/{case_id}")
    async def get_case(
        case_id: UUID,
        user: CurrentUser = Depends(lambda case_id=case_id: require_case_access(case_id))
    ):
        ...
    ```
    
    Args:
        case_id: UUID of the case to check access for
        write_access: If True, requires write permissions
        db: Database session
        current_user: Current authenticated user
    
    Returns:
        CurrentUser: The authenticated user (if access granted)
    
    Raises:
        HTTPException: 403 if access denied
    """
    check_case_access(case_id, current_user, db, write_access)
    return current_user

def check_case_archived(case_id: UUID, db: Session) -> None:
    """
    Check if case is archived (immutable)
    
    Args:
        case_id: UUID of the case
        db: Database session
    
    Raises:
        HTTPException: 400 if case is archived
    """
    case = db.query(Case).filter(Case.id == case_id).first()
    
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    if case.status == "ARCHIVED":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot modify archived case"
        )

"""Case and investigation management API endpoints"""
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime
from uuid import UUID
from app.db.models import (
    AuditLog,
    Case,
    CaseAssignment,
    CaseCollaborationComment,
    CaseCollaborationTask,
    CaseEvidence,
    CaseNote,
    Evidence,
    User,
)
from app.schemas.case import (
    CaseCreate, 
    CaseResponse, 
    CaseAssignRequest, 
    CaseAssignmentResponse,
    CaseEvidenceResponse,
    CaseDetailResponse,
    CaseStatusUpdateResponse,
    CaseNoteCreateRequest,
    CaseNoteResponse,
    CaseCommentCreateRequest,
    CaseCommentResponse,
    CaseTaskCreateRequest,
    CaseTaskUpdateRequest,
    CaseTaskResponse,
    CaseTimelineResponse,
    CaseTimelineEntryResponse,
)
from app.core.security import get_db, require_admin, CurrentUser, get_current_user
from app.services.audit import log_audit_event, get_client_ip, get_user_agent
from app.services.custody import log_custody_event
from app.services.case_access import check_case_access, check_case_archived
from app.services.case_collaboration import (
    build_case_comment_payload,
    build_case_note_payload,
    sign_case_comment_payload,
    sign_case_note_payload,
    verify_case_comment_signature,
    verify_case_note_signature,
)

router = APIRouter()


def _get_case_or_404(db: Session, case_id: UUID) -> Case:
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return case


def _serialize_note(note: CaseNote) -> CaseNoteResponse:
    return CaseNoteResponse(
        id=note.id,
        case_id=note.case_id,
        author_id=note.author_id,
        note=note.note,
        note_type=note.note_type,
        signature=note.signature,
        signature_key_id=note.signature_key_id,
        signature_valid=verify_case_note_signature(note),
        created_at=note.created_at,
    )


def _serialize_comment(comment: CaseCollaborationComment) -> CaseCommentResponse:
    return CaseCommentResponse(
        id=comment.id,
        case_id=comment.case_id,
        author_id=comment.author_id,
        comment=comment.comment,
        signature=comment.signature,
        signature_key_id=comment.signature_key_id,
        signature_valid=verify_case_comment_signature(comment),
        created_at=comment.created_at,
    )

@router.post("", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def create_case(
    case_data: CaseCreate,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Create a new case/investigation - ADMIN ONLY
    
    Cases organize evidence and investigators around specific investigations.
    Only administrators can create cases.
    
    Security:
    - Admin role required
    - Creates audit log (CASE_CREATED)
    - Case starts in OPEN status
    """
    
    # Create case
    case = Case(
        title=case_data.title,
        description=case_data.description,
        status="OPEN",
        created_by=current_user.id
    )
    
    db.add(case)
    db.commit()
    db.refresh(case)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="CASE_CREATED",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case.id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return case

@router.post("/{case_id}/assign", response_model=CaseAssignmentResponse, status_code=status.HTTP_201_CREATED)
async def assign_investigator(
    case_id: UUID,
    assignment_data: CaseAssignRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Assign investigator to case - ADMIN ONLY
    
    Only administrators can assign investigators to cases.
    Once assigned, investigators can access case evidence and link new evidence.
    
    Security:
    - Admin role required
    - Verifies investigator exists and has correct role
    - Prevents duplicate assignments
    - Creates audit log (INVESTIGATOR_ASSIGNED)
    """
    
    # Check if case exists
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    # Check if case is archived
    check_case_archived(case_id, db)
    
    # Verify investigator exists and has correct role
    investigator = db.query(User).filter(User.id == assignment_data.investigator_id).first()
    if not investigator:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigator not found"
        )
    
    if investigator.role.lower() != "investigator":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User is not an investigator"
        )
    
    # Check if already assigned
    existing_assignment = db.query(CaseAssignment).filter(
        CaseAssignment.case_id == case_id,
        CaseAssignment.investigator_id == assignment_data.investigator_id
    ).first()
    
    if existing_assignment:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Investigator is already assigned to this case"
        )
    
    # Create assignment
    assignment = CaseAssignment(
        case_id=case_id,
        investigator_id=assignment_data.investigator_id
    )
    
    db.add(assignment)
    db.commit()
    db.refresh(assignment)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="INVESTIGATOR_ASSIGNED",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return assignment

@router.post("/{case_id}/evidence/{evidence_id}", response_model=CaseEvidenceResponse, status_code=status.HTTP_201_CREATED)
async def link_evidence_to_case(
    case_id: UUID,
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """
    Link evidence to case - ASSIGNED INVESTIGATOR ONLY
    
    Links existing evidence to a case. Creates both custody and audit logs.
    Only investigators assigned to the case can link evidence.
    
    Security:
    - Requires case assignment (checked via case access control)
    - Verifies evidence exists
    - Prevents duplicate links
    - Cannot link to archived cases
    - Creates audit log (EVIDENCE_LINKED_TO_CASE)
    - Creates custody log on evidence (action: LINKED_TO_CASE)
    """
    
    # Check case access (write access required)
    check_case_access(case_id, current_user, db, write_access=True)
    
    # Check if case is archived
    check_case_archived(case_id, db)
    
    # Check if evidence exists
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )
    
    # Check if evidence already linked to this case
    existing_link = db.query(CaseEvidence).filter(
        CaseEvidence.case_id == case_id,
        CaseEvidence.evidence_id == evidence_id
    ).first()
    
    if existing_link:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Evidence is already linked to this case"
        )
    
    # Create link
    case_evidence = CaseEvidence(
        case_id=case_id,
        evidence_id=evidence_id,
        linked_by=current_user.id
    )
    
    db.add(case_evidence)
    db.commit()
    db.refresh(case_evidence)
    
    # Create custody log on evidence
    log_custody_event(
        db=db,
        evidence_id=evidence_id,
        action="LINKED_TO_CASE",
        performed_by=current_user.id
    )
    
    # Create audit log
    log_audit_event(
        db=db,
        action="EVIDENCE_LINKED_TO_CASE",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return case_evidence

@router.get("", response_model=List[CaseResponse], status_code=status.HTTP_200_OK)
async def list_cases(
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """
    List cases based on user role
    
    Access Rules:
    - ADMIN: See all cases
    - INVESTIGATOR: See only assigned cases
    - AUDITOR: See all cases (read-only)
    - COMPLIANCE_OFFICER: See all cases (read-only)
    - USER: No access
    
    Security:
    - Role-based filtering
    - No pagination (assumes reasonable case count)
    """
    
    role = current_user.role.lower()
    
    # Admin, auditor, and compliance officer see all cases
    if role in ["admin", "auditor", "compliance_officer"]:
        cases = db.query(Case).order_by(Case.created_at.desc()).all()
        return cases
    
    # Investigator sees only assigned cases
    if role == "investigator":
        # Get assigned case IDs
        assignments = db.query(CaseAssignment).filter(
            CaseAssignment.investigator_id == current_user.id
        ).all()
        
        case_ids = [assignment.case_id for assignment in assignments]
        
        if not case_ids:
            return []
        
        cases = db.query(Case).filter(
            Case.id.in_(case_ids)
        ).order_by(Case.created_at.desc()).all()
        
        return cases
    
    # Other roles have no access
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="You do not have permission to view cases"
    )

@router.get("/{case_id}", response_model=CaseDetailResponse, status_code=status.HTTP_200_OK)
async def get_case_details(
    case_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """
    Get detailed case information - WITH ACCESS CONTROL
    
    Returns case details including:
    - Basic case information
    - List of assigned investigators
    - List of linked evidence IDs
    
    Security:
    - Enforces case-level access control
    - Admin: full access
    - Investigator: only if assigned
    - Auditor/compliance officer: read-only access to all
    """
    
    # Check case access (read access)
    check_case_access(case_id, current_user, db, write_access=False)
    
    # Get case
    case = db.query(Case).filter(Case.id == case_id).first()
    
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    # Get assigned investigators
    assignments = db.query(CaseAssignment).filter(
        CaseAssignment.case_id == case_id
    ).all()
    
    assigned_investigators = [assignment.investigator_id for assignment in assignments]
    
    # Get linked evidence
    evidence_links = db.query(CaseEvidence).filter(
        CaseEvidence.case_id == case_id
    ).all()
    
    linked_evidence_ids = [link.evidence_id for link in evidence_links]
    
    return CaseDetailResponse(
        id=case.id,
        title=case.title,
        description=case.description,
        status=case.status,
        created_by=case.created_by,
        created_at=case.created_at,
        assigned_investigators=assigned_investigators,
        linked_evidence_ids=linked_evidence_ids
    )


@router.post("/{case_id}/close", response_model=CaseStatusUpdateResponse, status_code=status.HTTP_200_OK)
async def close_case(
    case_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Close an OPEN case. Admin or assigned investigator may close."""

    check_case_access(case_id, current_user, db, write_access=True)
    case = _get_case_or_404(db, case_id)

    if case.status == "ARCHIVED":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Archived case cannot be closed")
    if case.status == "CLOSED":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Case is already closed")

    case.status = "CLOSED"
    db.commit()
    db.refresh(case)

    log_audit_event(
        db=db,
        action="CASE_CLOSED",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return CaseStatusUpdateResponse(
        id=case.id,
        status=case.status,
        updated_at=datetime.utcnow(),
        message="Case closed successfully",
    )


@router.post("/{case_id}/archive", response_model=CaseStatusUpdateResponse, status_code=status.HTTP_200_OK)
async def archive_case(
    case_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Archive a CLOSED case (admin only)."""

    case = _get_case_or_404(db, case_id)
    if case.status == "ARCHIVED":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Case is already archived")
    if case.status != "CLOSED":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Only CLOSED cases can be archived")

    case.status = "ARCHIVED"
    db.commit()
    db.refresh(case)

    log_audit_event(
        db=db,
        action="CASE_ARCHIVED",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return CaseStatusUpdateResponse(
        id=case.id,
        status=case.status,
        updated_at=datetime.utcnow(),
        message="Case archived successfully",
    )


@router.get("/{case_id}/notes", response_model=List[CaseNoteResponse], status_code=status.HTTP_200_OK)
async def list_case_notes(
    case_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """List signed investigation notes for a case."""

    check_case_access(case_id, current_user, db, write_access=False)
    notes = db.query(CaseNote).filter(CaseNote.case_id == case_id).order_by(CaseNote.created_at.desc()).all()
    return [_serialize_note(note) for note in notes]


@router.post("/{case_id}/notes", response_model=CaseNoteResponse, status_code=status.HTTP_201_CREATED)
async def create_case_note(
    case_id: UUID,
    payload: CaseNoteCreateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Create signed case annotation (investigator/admin write path)."""

    check_case_access(case_id, current_user, db, write_access=True)
    check_case_archived(case_id, db)
    _get_case_or_404(db, case_id)

    created_at = datetime.utcnow()
    note_payload = build_case_note_payload(
        case_id=str(case_id),
        author_id=str(current_user.id),
        note=payload.note.strip(),
        note_type=payload.note_type,
        created_at=created_at,
    )
    signature_blob = sign_case_note_payload(note_payload)

    note = CaseNote(
        case_id=case_id,
        author_id=current_user.id,
        note=payload.note.strip(),
        note_type=payload.note_type,
        signature=signature_blob["signature"],
        signature_key_id=signature_blob["signature_key_id"],
        created_at=created_at,
    )
    db.add(note)
    db.commit()
    db.refresh(note)

    log_audit_event(
        db=db,
        action="CASE_NOTE_ADDED",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case_id),
        details=f"note_id={note.id}; note_type={payload.note_type}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _serialize_note(note)


@router.get("/{case_id}/comments", response_model=List[CaseCommentResponse], status_code=status.HTTP_200_OK)
async def list_case_comments(
    case_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """List collaboration comments for a case."""

    check_case_access(case_id, current_user, db, write_access=False)
    comments = db.query(CaseCollaborationComment).filter(
        CaseCollaborationComment.case_id == case_id
    ).order_by(CaseCollaborationComment.created_at.desc()).all()
    return [_serialize_comment(comment) for comment in comments]


@router.post("/{case_id}/comments", response_model=CaseCommentResponse, status_code=status.HTTP_201_CREATED)
async def create_case_comment(
    case_id: UUID,
    payload: CaseCommentCreateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Create signed collaboration comment for case discussions."""

    check_case_access(case_id, current_user, db, write_access=False)
    _get_case_or_404(db, case_id)

    created_at = datetime.utcnow()
    comment_payload = build_case_comment_payload(
        case_id=str(case_id),
        author_id=str(current_user.id),
        comment=payload.comment.strip(),
        created_at=created_at,
    )
    signature_blob = sign_case_comment_payload(comment_payload)

    comment = CaseCollaborationComment(
        case_id=case_id,
        author_id=current_user.id,
        comment=payload.comment.strip(),
        signature=signature_blob["signature"],
        signature_key_id=signature_blob["signature_key_id"],
        created_at=created_at,
    )
    db.add(comment)
    db.commit()
    db.refresh(comment)

    log_audit_event(
        db=db,
        action="CASE_COMMENT_ADDED",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case_id),
        details=f"comment_id={comment.id}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _serialize_comment(comment)


@router.get("/{case_id}/tasks", response_model=List[CaseTaskResponse], status_code=status.HTTP_200_OK)
async def list_case_tasks(
    case_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """List collaboration tasks for a case."""

    check_case_access(case_id, current_user, db, write_access=False)
    tasks = db.query(CaseCollaborationTask).filter(
        CaseCollaborationTask.case_id == case_id
    ).order_by(CaseCollaborationTask.created_at.desc()).all()
    return tasks


@router.post("/{case_id}/tasks", response_model=CaseTaskResponse, status_code=status.HTTP_201_CREATED)
async def create_case_task(
    case_id: UUID,
    payload: CaseTaskCreateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Create collaboration task on case (investigator/admin)."""

    check_case_access(case_id, current_user, db, write_access=True)
    check_case_archived(case_id, db)
    _get_case_or_404(db, case_id)

    if payload.assigned_to:
        assigned_user = db.query(User).filter(User.id == payload.assigned_to).first()
        if not assigned_user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assigned user not found")

    task = CaseCollaborationTask(
        case_id=case_id,
        created_by=current_user.id,
        assigned_to=payload.assigned_to,
        title=payload.title.strip(),
        description=payload.description,
        status="OPEN",
        due_at=payload.due_at,
    )
    db.add(task)
    db.commit()
    db.refresh(task)

    log_audit_event(
        db=db,
        action="CASE_TASK_CREATED",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case_id),
        details=f"task_id={task.id}; assigned_to={task.assigned_to}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return task


@router.patch("/{case_id}/tasks/{task_id}", response_model=CaseTaskResponse, status_code=status.HTTP_200_OK)
async def update_case_task(
    case_id: UUID,
    task_id: UUID,
    payload: CaseTaskUpdateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Update task status for collaborative case workflows."""

    check_case_access(case_id, current_user, db, write_access=False)
    task = db.query(CaseCollaborationTask).filter(
        CaseCollaborationTask.id == task_id,
        CaseCollaborationTask.case_id == case_id,
    ).first()
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")

    if current_user.role != "admin" and current_user.id not in [task.created_by, task.assigned_to]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only task creator, assignee, or admin can update task",
        )

    task.status = payload.status
    if payload.status == "DONE":
        task.completed_at = datetime.utcnow()
    elif payload.status != "DONE":
        task.completed_at = None

    db.commit()
    db.refresh(task)

    log_audit_event(
        db=db,
        action="CASE_TASK_UPDATED",
        user_id=current_user.id,
        resource_type="CASE",
        resource_id=str(case_id),
        details=f"task_id={task.id}; status={payload.status}; note={payload.note or ''}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return task


@router.get("/{case_id}/timeline", response_model=CaseTimelineResponse, status_code=status.HTTP_200_OK)
async def get_case_timeline(
    case_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Unified investigation timeline for assignments, evidence links, notes, tasks, and case audits."""

    check_case_access(case_id, current_user, db, write_access=False)
    case = _get_case_or_404(db, case_id)

    events: List[CaseTimelineEntryResponse] = [
        CaseTimelineEntryResponse(
            event_type="CASE_CREATED",
            timestamp=case.created_at,
            actor_id=case.created_by,
            reference_id=str(case.id),
            details=f"Case created with status={case.status}",
        )
    ]

    assignments = db.query(CaseAssignment).filter(CaseAssignment.case_id == case_id).all()
    for item in assignments:
        events.append(
            CaseTimelineEntryResponse(
                event_type="INVESTIGATOR_ASSIGNED",
                timestamp=item.assigned_at,
                actor_id=item.investigator_id,
                reference_id=str(item.id),
                details=f"Investigator assigned to case",
            )
        )

    links = db.query(CaseEvidence).filter(CaseEvidence.case_id == case_id).all()
    for item in links:
        events.append(
            CaseTimelineEntryResponse(
                event_type="EVIDENCE_LINKED",
                timestamp=item.linked_at,
                actor_id=item.linked_by,
                reference_id=str(item.evidence_id),
                details="Evidence linked to case",
            )
        )

    notes = db.query(CaseNote).filter(CaseNote.case_id == case_id).all()
    for item in notes:
        events.append(
            CaseTimelineEntryResponse(
                event_type="CASE_NOTE_ADDED",
                timestamp=item.created_at,
                actor_id=item.author_id,
                reference_id=str(item.id),
                details=f"{item.note_type} note added",
            )
        )

    comments = db.query(CaseCollaborationComment).filter(CaseCollaborationComment.case_id == case_id).all()
    for item in comments:
        events.append(
            CaseTimelineEntryResponse(
                event_type="CASE_COMMENT_ADDED",
                timestamp=item.created_at,
                actor_id=item.author_id,
                reference_id=str(item.id),
                details="Collaboration comment added",
            )
        )

    tasks = db.query(CaseCollaborationTask).filter(CaseCollaborationTask.case_id == case_id).all()
    for item in tasks:
        events.append(
            CaseTimelineEntryResponse(
                event_type="CASE_TASK_CREATED",
                timestamp=item.created_at,
                actor_id=item.created_by,
                reference_id=str(item.id),
                details=f"Task created status={item.status}; title={item.title}",
            )
        )
        if item.completed_at:
            events.append(
                CaseTimelineEntryResponse(
                    event_type="CASE_TASK_COMPLETED",
                    timestamp=item.completed_at,
                    actor_id=item.assigned_to,
                    reference_id=str(item.id),
                    details=f"Task completed title={item.title}",
                )
            )

    case_audits = db.query(AuditLog).filter(
        AuditLog.resource_type == "CASE",
        AuditLog.resource_id == str(case_id),
    ).all()
    for item in case_audits:
        events.append(
            CaseTimelineEntryResponse(
                event_type=f"AUDIT::{item.action}",
                timestamp=item.timestamp,
                actor_id=item.user_id,
                reference_id=str(item.id),
                details=item.details,
            )
        )

    events.sort(key=lambda event: event.timestamp, reverse=False)
    return CaseTimelineResponse(case_id=case_id, total_events=len(events), events=events)

"""Audit logging middleware for automatic event capture"""
from typing import Optional
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from fastapi import Response
from app.db.session import SessionLocal
from app.services.audit import log_audit_event, get_client_ip, get_user_agent
from app.core.security import decode_access_token
from uuid import UUID

class AuditMiddleware(BaseHTTPMiddleware):
    """Middleware to automatically log sensitive actions"""
    
    # Paths to exclude from audit logging
    EXCLUDED_PATHS = [
        "/docs",
        "/openapi.json",
        "/redoc",
        "/favicon.ico",
        "/"
    ]
    
    # Methods that trigger audit logs
    AUDITED_METHODS = ["POST", "PUT", "DELETE"]
    
    async def dispatch(self, request: Request, call_next):
        """Process request and log audit events"""
        
        # Execute the request first
        response = await call_next(request)
        
        # Only log successful requests (2xx status codes)
        if response.status_code < 200 or response.status_code >= 300:
            return response
        
        # Check if path should be excluded
        path = request.url.path
        if any(path.startswith(excluded) for excluded in self.EXCLUDED_PATHS):
            return response
        
        # Only log specific HTTP methods
        if request.method not in self.AUDITED_METHODS and request.method != "POST":
            return response
        
        # Extract user information from Authorization header (if present)
        user_id = None
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.replace("Bearer ", "")
            try:
                payload = decode_access_token(token)
                user_id_str = payload.get("sub")
                if user_id_str:
                    user_id = UUID(user_id_str)
            except:
                pass  # Unauthenticated request
        
        # Determine action based on path and method
        action = self._determine_action(path, request.method)
        
        if action:
            # Log the audit event
            db = SessionLocal()
            try:
                log_audit_event(
                    db=db,
                    action=action,
                    user_id=user_id,
                    resource_type=self._extract_resource_type(path),
                    ip_address=get_client_ip(request),
                    user_agent=get_user_agent(request)
                )
            finally:
                db.close()
        
        return response
    
    def _determine_action(self, path: str, method: str) -> Optional[str]:
        """Map request path and method to audit action"""
        
        # Login attempts
        if "/auth/login" in path and method == "POST":
            return "LOGIN_SUCCESS"
        
        # User operations
        if "/users/register" in path and method == "POST":
            return "USER_CREATED"
        
        if "/users/all" in path and method == "GET":
            return "USER_LIST_VIEWED"
        
        # Generic fallback
        if method == "POST":
            return f"{path.split('/')[-1].upper()}_CREATED"
        elif method == "PUT":
            return f"{path.split('/')[-1].upper()}_UPDATED"
        elif method == "DELETE":
            return f"{path.split('/')[-1].upper()}_DELETED"
        
        return None
    
    def _extract_resource_type(self, path: str) -> Optional[str]:
        """Extract resource type from path"""
        if "/users" in path:
            return "USER"
        elif "/auth" in path:
            return "AUTH"
        elif "/audit" in path:
            return "AUDIT"
        return None

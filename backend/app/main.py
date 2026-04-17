from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from app.db.session import engine
from app.db.models import Base
from app.api.users import router as users_router
from app.api.auth import router as auth_router
from app.api.audit import router as audit_router
from app.api.evidence import router as evidence_router
from app.api.cases import router as cases_router
from app.api.alerts import router as alerts_router
from app.api.incidents import router as incidents_router
from app.api.reports import router as reports_router
from app.api.compliance import router as compliance_router
from app.api.zero_trust import router as zero_trust_router
from app.middleware.audit import AuditMiddleware
from app.services.kms import validate_kms_bootstrap
from app.services.integrity_monitor import start_integrity_monitor_worker, stop_integrity_monitor_worker
from app.services.policy_management import hydrate_runtime_policies
from app.db.session import SessionLocal
import os
import re

# Validate required environment variables at startup
def validate_environment():
    """Validate all required environment variables are present"""
    required_vars = {
        "DATABASE_URL": "PostgreSQL database connection string",
        "JWT_SECRET_KEY": "Secret key for JWT token signing",
        "EVIDEX_MASTER_KEY": "Master encryption key for evidence files"
    }
    
    missing_vars = []
    for var, description in required_vars.items():
        if not os.getenv(var):
            missing_vars.append(f"{var} ({description})")
    
    if missing_vars:
        error_msg = "Missing required environment variables:\n" + "\n".join(f"  - {v}" for v in missing_vars)
        raise RuntimeError(error_msg)
    
    # Validate JWT_SECRET_KEY is strong enough
    jwt_key = os.getenv("JWT_SECRET_KEY", "")
    if len(jwt_key) < 32:
        raise RuntimeError("JWT_SECRET_KEY must be at least 32 characters long for security")
    
    # Validate EVIDEX_MASTER_KEY is correct length
    master_key = os.getenv("EVIDEX_MASTER_KEY", "")
    if len(master_key) != 64:
        raise RuntimeError("EVIDEX_MASTER_KEY must be exactly 64 characters (32 bytes hex-encoded)")

    # Validate KMS provider bootstrap and key readiness
    kms_status = validate_kms_bootstrap()
    if not kms_status.get("ready", False):
        raise RuntimeError("KMS bootstrap validation failed")
    
    print(f"✅ Environment validation passed (KMS provider={kms_status.get('provider')}, key_id={kms_status.get('key_id')})")

# Run environment validation
validate_environment()

# Create database tables
Base.metadata.create_all(bind=engine)

# Apply persisted policy versions into runtime config before serving requests.
db_bootstrap = SessionLocal()
try:
    hydrate_runtime_policies(db_bootstrap)
finally:
    db_bootstrap.close()

app = FastAPI(
    title="Evidex API",
    version="1.0.0",
    description="Digital Evidence Management System with Blockchain Integration"
)

# Allow local frontend dev servers and optional extra origins from env.
# Example: CORS_ORIGINS="https://app.example.com,https://staging.example.com"
default_cors_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
]
extra_cors_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "").split(",")
    if origin.strip()
]
allowed_cors_origins = list(dict.fromkeys(default_cors_origins + extra_cors_origins))

local_dev_origin_regex = re.compile(r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$")


@app.middleware("http")
async def local_dev_cors_fallback(request: Request, call_next):
    """Guarantee CORS headers for local development preflight requests."""
    origin = request.headers.get("origin", "")
    is_local_dev_origin = bool(local_dev_origin_regex.match(origin))

    if request.method == "OPTIONS" and is_local_dev_origin:
        preflight_response = Response(status_code=200)
        preflight_response.headers["Access-Control-Allow-Origin"] = origin
        preflight_response.headers["Access-Control-Allow-Credentials"] = "true"
        preflight_response.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,PATCH,DELETE,OPTIONS"
        requested_headers = request.headers.get("access-control-request-headers", "Authorization,Content-Type")
        preflight_response.headers["Access-Control-Allow-Headers"] = requested_headers
        preflight_response.headers["Vary"] = "Origin"
        return preflight_response

    response = await call_next(request)

    if is_local_dev_origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Vary"] = "Origin"

    return response

# Configure CORS to allow React frontend access
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_cors_origins,
    # Accept localhost dev servers on dynamic ports (e.g., 5173/5174/5175)
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],  # Allow all HTTP methods (GET, POST, PUT, DELETE, etc.)
    allow_headers=["*"],  # Allow all headers including Authorization
)

# Add audit logging middleware
app.add_middleware(AuditMiddleware)

# Include routers
app.include_router(auth_router, prefix="/auth", tags=["Authentication"])
app.include_router(users_router, prefix="/users", tags=["Users"])
app.include_router(audit_router, prefix="/audit", tags=["Audit Logs"])
app.include_router(evidence_router, prefix="/evidence", tags=["Evidence"])
app.include_router(cases_router, prefix="/cases", tags=["Cases"])
app.include_router(alerts_router, prefix="/alerts", tags=["Security Alerts"])
app.include_router(incidents_router, prefix="/incidents", tags=["Incidents"])
app.include_router(reports_router, prefix="/reports", tags=["Legal Reports"])
app.include_router(compliance_router, prefix="/compliance", tags=["Compliance"])
app.include_router(zero_trust_router, prefix="/zero-trust", tags=["Zero Trust Security"])


@app.on_event("startup")
async def startup_integrity_monitor() -> None:
    """Start continuous integrity monitor worker when enabled."""
    await start_integrity_monitor_worker()


@app.on_event("shutdown")
async def shutdown_integrity_monitor() -> None:
    """Stop integrity monitor worker gracefully."""
    await stop_integrity_monitor_worker()

@app.get("/")
def home():
    """Health check endpoint"""
    try:
        with engine.connect() as conn:
            from sqlalchemy import text
            conn.execute(text("SELECT 1"))
        return {"status": "Postgres connected 🎉"}
    except Exception as e:
        return {"error": str(e)}
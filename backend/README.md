# Evidex Backend

## Run the Backend

### 1. Open terminal in backend folder

```powershell
cd backend
```

### 2. Create and activate virtual environment

Recommended Python version: 3.8-3.12.

If multiple Python versions are installed on Windows, use Python 3.8 explicitly:

```powershell
py -3.8 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Set required environment variables

The app validates these at startup:

- DATABASE_URL
- JWT_SECRET_KEY (minimum 32 characters)
- EVIDEX_MASTER_KEY (exactly 64 hex characters)

Windows (PowerShell example):

```powershell
$env:DATABASE_URL = "postgresql+pg8000://USER:PASSWORD@HOST:5432/DB_NAME"
$env:JWT_SECRET_KEY = "your_super_long_secret_key_at_least_32_chars"
$env:EVIDEX_MASTER_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

macOS/Linux (bash/zsh example):

```bash
export DATABASE_URL="postgresql+pg8000://USER:PASSWORD@HOST:5432/DB_NAME"
export JWT_SECRET_KEY="your_super_long_secret_key_at_least_32_chars"
export EVIDEX_MASTER_KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

### 5. Start the API server

Recommended dedicated Evidex port:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8010 --reload
```

Alternative (if 8010 is not available):

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8011 --reload
```

### 6. Verify backend is running

- Health/root check: http://127.0.0.1:8010/
- Swagger docs: http://127.0.0.1:8010/docs

If you started on 8011, replace 8010 with 8011 in URLs.

## Local API Contract Check

Run the local frontend-backend API contract validation (no external API keys required):

```bash
python tools/check_api_contracts.py
```

Or run through pytest:

```bash
pytest tests/test_api_contracts_local.py
```

Run schema-level contract validation (frontend interfaces vs backend schema fields):

```bash
python tools/check_api_schema_contracts.py
```

Or run through pytest:

```bash
pytest tests/test_api_schema_contracts_local.py
```

Run API/UI permissions-matrix validation:

```bash
python tools/check_permissions_matrix.py
```

Or run through pytest:

```bash
pytest tests/test_permissions_matrix_local.py
```

Run frontend-facing payload-shape contract tests:

```bash
pytest tests/test_cases_alerts_payload_shapes.py tests/test_reports_incidents_payload_shapes.py tests/test_compliance_zero_trust_payload_shapes.py
```

Run targeted security regression tests:

```bash
pytest tests/test_security_lockout.py tests/test_security_core.py tests/test_password_policy.py tests/test_password_policy_utils.py tests/test_mfa_helpers.py tests/test_refresh_token_helpers.py tests/test_magic_number_validation.py tests/test_malware_scan.py tests/test_crypto_migration.py tests/test_custody_signing.py tests/test_evidence_sealing_payload.py tests/test_signed_export_verification.py tests/test_key_management.py tests/test_kms_provider.py tests/test_kms_bootstrap.py
```

Run staged quality gates locally (lint, unit, integration, contract, smoke):

```bash
python -m compileall app
pytest tests/test_password_policy.py tests/test_password_policy_utils.py tests/test_mfa_helpers.py tests/test_magic_number_validation.py tests/test_malware_scan.py tests/test_refresh_token_helpers.py
pytest tests/test_compliance_module15_schemas.py tests/test_custody_transfer_schema.py tests/test_evidence_sealing_schemas.py tests/test_hash_migration_module16.py tests/test_incident_request_constraints.py tests/test_incident_schemas.py tests/test_integrity_bulk_schema.py tests/test_integrity_monitor_trends.py tests/test_lifecycle_module13_schemas.py tests/test_policy_management_module16_schemas.py
python tools/check_api_contracts.py
python tools/check_api_schema_contracts.py
python tools/check_permissions_matrix.py
pytest tests/test_api_contracts_local.py tests/test_api_schema_contracts_local.py tests/test_permissions_matrix_local.py tests/test_cases_alerts_payload_shapes.py tests/test_reports_incidents_payload_shapes.py tests/test_compliance_zero_trust_payload_shapes.py
pytest tests/test_security_lockout.py tests/test_security_core.py tests/test_signed_export_verification.py
```

# EVIDEX Technical Deep Dive

## 1. Document Intent

This document explains EVIDEX from an engineering perspective for architects, reviewers, and contributors.

It answers:
- How the platform is structured.
- How major workflows are implemented.
- How trust, integrity, and governance are enforced.
- How quality is maintained through contracts and tests.

This is intentionally detailed and focuses on system behavior, boundaries, and design choices.

## 2. System Overview

EVIDEX is a role-aware evidence operations platform that combines:
- Secure evidence ingestion and protected storage.
- Integrity verification and custody traceability.
- Case collaboration and investigative workflow tracking.
- Alerting, risk context, and incident handling.
- Compliance posture and governance-oriented reporting.

The central architectural principle is trust continuity:
- Preserve evidence integrity over time.
- Preserve action traceability across actors.
- Preserve role boundaries for sensitive operations.
- Preserve frontend-backend contract alignment to reduce integration drift.

## 3. Technology Profile

### 3.1 Frontend
- Framework: React with TypeScript.
- Build/runtime: Vite.
- Organization: page-level domain modules with API client separation.
- Primary concerns: route protection, typed payload handling, role-conditioned UI behavior.

### 3.2 Backend
- Framework: FastAPI.
- Data layer: SQLAlchemy ORM models and session management.
- Schema layer: Pydantic request/response classes.
- Service layer: domain services for crypto, integrity, custody, risk, compliance, lifecycle, policy workflows.
- API surface: role-guarded endpoints grouped by functional domain.

### 3.3 Artifact Storage
- Encrypted evidence blobs are persisted in storage paths referenced by DB metadata.
- Quarantine path supports suspicious payload isolation.
- Metadata and operational records are persisted in relational tables.

## 4. Layered Architecture

EVIDEX follows a practical layered architecture.

### 4.1 Presentation Layer
Responsibilities:
- Render domain workflows by role.
- Enforce route-level user experience constraints.
- Call typed API clients and handle service responses.

### 4.2 API Layer
Responsibilities:
- Expose domain routes.
- Enforce authentication/authorization requirements.
- Validate requests and shape output schemas.
- Delegate business logic to service layer.

### 4.3 Service Layer
Responsibilities:
- Implement cross-endpoint domain logic.
- Centralize sensitive operations (integrity checks, signing, policy application).
- Keep API controllers thin and consistent.

### 4.4 Data Layer
Responsibilities:
- Persist entities and relationships for evidence, cases, incidents, governance records.
- Support transactional updates with auditable history context.

### 4.5 Artifact Layer
Responsibilities:
- Persist encrypted evidence payloads.
- Support retrieval for verification workflows.
- Keep operational metadata separate from binary payload storage.

## 5. Security Design Model

### 5.1 Access Governance
- Role-driven endpoint authorization.
- Role-conditioned page and action visibility.
- Explicitly restricted routes for privileged operations.

### 5.2 Integrity Assurance
- Evidence hashing at ingestion.
- Verification workflows compare expected and computed values.
- Status outputs propagate to reporting and monitoring contexts.

### 5.3 Confidentiality Controls
- Evidence encryption before storage write.
- Utility/services around key wrapping and management behavior.
- Key-access-related audit events for sensitive cryptographic actions.

### 5.4 Session and Identity Controls
- MFA setup, verification, disable, and recovery flows.
- Session revocation controls (single-session and revoke-all patterns).
- Password policy and reuse/rotation support paths.

### 5.5 Monitoring and Response Controls
- Alert generation and resolution workflows.
- Incident lifecycle support with assignments and timeline events.
- Risk-scoring and governance surfaces for prioritization.

## 6. Domain Model (Conceptual)

Core conceptual entities include:
- User and role context.
- Evidence metadata and encrypted storage path references.
- Integrity and hash records.
- Custody logs and collaboration records.
- Case, assignment, and case-evidence relationships.
- Security alerts and incidents.
- Compliance controls, mappings, posture artifacts.
- Policy requests, approvals, versions.

Key relationship patterns:
- Evidence can be linked to cases and custody timelines.
- Alerts can link/escalate into incidents.
- Compliance mapping references evidence, cases, and report artifacts.
- Policy governance tracks request and approval lineage.

## 7. Primary Workflow Sequences

### 7.1 Evidence Ingestion Sequence
1. Authenticated user submits evidence.
2. System validates payload constraints and metadata.
3. Hash baseline is computed.
4. Evidence payload is encrypted.
5. Encrypted artifact is stored and metadata persisted.
6. Related trace records are generated for review continuity.

### 7.2 Integrity Verification Sequence
1. Verification is requested for target evidence.
2. Encrypted payload is retrieved.
3. Computed hash is compared against baseline/hash records.
4. Verification status is returned and propagated to user/report contexts.
5. Alerting/monitoring services can consume failure outcomes.

### 7.3 Case Collaboration Sequence
1. Case is created and ownership/assignment set.
2. Evidence is linked to case scope.
3. Notes/comments/tasks are added as investigation progresses.
4. Timeline and status transitions support team coordination.
5. Outputs become reviewable in report/audit workflows.

### 7.4 Alert to Incident Sequence
1. Alert is generated or reviewed.
2. Incident is created directly or linked from alert.
3. Assignee, status, and timeline events are maintained.
4. Incident bundle/report outputs summarize context and progression.

### 7.5 Compliance Mapping Sequence
1. Controls in scope are listed.
2. Mappings are created against relevant artifacts.
3. Posture and gap outputs are computed.
4. Package/report exports are generated for governance stakeholders.

## 8. Contract Discipline and Drift Prevention

EVIDEX includes local contract validation tooling to keep UI and API aligned.

### 8.1 Endpoint Contract Checks
Purpose:
- Verify that expected frontend API calls have matching backend routes.

Value:
- Prevent runtime failures from missing/renamed routes.

### 8.2 Schema Contract Checks
Purpose:
- Verify key response/request field expectations between frontend interfaces and backend schema classes.

Value:
- Catch payload shape drift early.

### 8.3 Permission Matrix Checks
Purpose:
- Validate backend dependency-based role enforcement and frontend protected-route role mapping.

Value:
- Keep role behavior consistent across stack layers.

## 9. Testing Strategy (Detailed)

### 9.1 Unit/Utility Focus
Covered areas include:
- Crypto helpers and migration compatibility.
- Password and MFA utilities.
- Lockout/session-related helpers.
- Signature verification helpers.
- File content validation and malware heuristics.

### 9.2 Schema and Payload Shape Focus
Covered areas include:
- Case, alert, incident, report, compliance, zero-trust response shapes.
- Validation behavior for key request payloads.

### 9.3 Integration Contract Focus
Covered areas include:
- API route manifests.
- Schema manifests.
- Permission manifests.

### 9.4 Quality Gate Intent
Quality gates are designed to prevent:
- Security-control regressions.
- Frontend/backend integration mismatch.
- Silent role-permission drift.

## 10. Frontend Composition Details

Primary functional pages:
- Home and role entry points.
- Auth pages.
- Dashboard variants by role.
- Evidence, Cases, Alerts, Incidents, Reports, Security, Compliance surfaces.

Frontend design patterns used:
- Domain-specific API client modules.
- Typed interfaces for API contracts.
- Reusable protected route and layout wrappers.
- Role-conditioned actions to avoid invalid UI pathways.

## 11. Backend Composition Details

Backend organization includes:
- API routing by domain.
- Service modules encapsulating core logic.
- Schema classes per domain response/request set.
- Models and DB session utilities.

Design principle:
- Keep domain logic in services, not embedded in route handlers.

## 12. Operational Runtime Considerations

### 12.1 Environment Requirements
- Supported Python version constraints are important for dependency compatibility.
- Required environment variables must be set for startup and security context.

### 12.2 Port and Service Clarity
- Backend and frontend ports should be explicit and stable in local workflows.
- Multiple local APIs can cause accidental endpoint confusion if base URLs are not controlled.

### 12.3 Demo/Review Readiness
- Seed/demo data and role accounts improve deterministic demonstrations.
- Contract checks are useful pre-demo sanity gates.

## 13. Compliance and Governance Perspective

EVIDEX supports governance outcomes through:
- Mapped controls and posture computation.
- Audit package generation paths.
- Policy change request and review lifecycle.
- Traceable operational actions linked to actors and timestamps.

This enables practical alignment between day-to-day operations and oversight expectations.

## 14. Engineering Decisions and Tradeoffs

### 14.1 Why Layered Services
Benefit:
- Easier testing and cleaner API handlers.
Tradeoff:
- More modules and cross-layer contracts to maintain.

### 14.2 Why Contract Manifests
Benefit:
- Early detection of route/schema drift.
Tradeoff:
- Contract files must be maintained as features evolve.

### 14.3 Why Role-Conditioned UX
Benefit:
- Fewer invalid actions and clearer user boundaries.
Tradeoff:
- Additional frontend and backend synchronization effort.

## 15. Suggested Next Technical Enhancements

1. Add broader browser-based end-to-end automation for multi-role critical journeys.
2. Add targeted performance profiling for high-volume evidence/report workflows.
3. Add richer operational observability (domain-level metrics and dashboards).
4. Strengthen release gating by mapping test suites to risk categories.
5. Expand resilience tests around service startup/environment mismatch scenarios.

## 16. Reviewer Quick Checklist

For technical reviewers:
1. Verify role-based route behavior in both frontend and backend.
2. Verify evidence ingestion and integrity verification outputs.
3. Verify case/incident lifecycle transitions and timeline events.
4. Run endpoint/schema/permission contract checks.
5. Validate report/compliance output generation paths.

## 17. Conclusion

EVIDEX is engineered as a trust-centered operational platform, not a simple evidence file store.

Its technical strength comes from combining:
- Security controls,
- Traceability workflows,
- Contract discipline,
- Role-governed operational behavior,
- And governance-oriented output generation.

This architecture supports practical investigation execution while maintaining defensible process integrity.

# EVIDEX

Secure Digital Evidence and Chain-of-Custody Management Platform.

EVIDEX is a role-based investigation platform that helps organizations securely ingest, track, verify, and report on digital evidence. The core value is trust: proving that evidence has not been altered, proving who handled it and when, and producing defensible reports for audits and legal workflows.

## What EVIDEX Solves

Traditional evidence handling (shared folders, manual notes, disconnected tools) creates major risks:
- Evidence tampering is hard to detect.
- Custody history is incomplete or inconsistent.
- Access control is weak and hard to audit.
- Reporting for legal/compliance teams is slow and manual.

EVIDEX solves this with:
- Secure intake and encrypted storage.
- Hash-based integrity verification.
- Chain-of-custody records with signed events.
- Role-based workflows for admins, investigators, auditors, and compliance officers.
- Reporting and compliance mapping features.

## Core Capability Areas

- Identity and Access: login, role-based authorization, MFA, session controls.
- Evidence Security: upload, metadata capture, encryption, verification, lifecycle controls.
- Case Operations: case creation, assignment, linking evidence, notes/comments/tasks.
- Security Operations: alerts, risk scoring, incident management workflows.
- Governance and Compliance: policy controls, compliance mapping, audit/report exports.

## Roles

- System Administrator: governs users, policies, security posture, and privileged actions.
- Investigator: executes evidence and case workflows.
- Auditor: validates integrity and reviews traceability with read-focused access.
- Compliance Officer: tracks control coverage and prepares audit-ready outputs.

## Repository Structure

- `backend/`: FastAPI API, services, models, schemas, tests, tooling.
- `frontend/`: React + TypeScript + Vite application.
- `docs/`: long-form non-technical, technical.

## Run the Project

Use the role-specific setup guides:
- Backend setup: `backend/README.md`
- Frontend setup: `frontend/README.md`

## Documentation for Third-Party Review

- Non-technical feature and role description:
  - `docs/PROJECT_DESCRIPTION_NON_TECHNICAL.md`
- Detailed technical architecture and implementation:
  - `docs/PROJECT_TECHNICAL_DEEP_DIVE.md`

## Quick Reviewer Notes

If you are reviewing the project quickly:
1. Read this file for scope and intent.
2. Read the non-technical document for product-level behavior.
3. Read the technical deep dive for architecture and internals.


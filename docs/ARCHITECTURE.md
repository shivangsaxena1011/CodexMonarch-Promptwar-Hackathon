# OfferTrust — System Architecture

## 1. High-Level Architecture

OfferTrust follows a clean, layered architecture designed to run smoothly on a standard Windows 11 laptop (16 GB RAM, integrated graphics, no GPU required):

1. **Presentation Layer (`frontend/`)**: Modular ES-Module SPA (`index.html`, `styles.css`, `api.js`, `components.js`, `views_public.js`, `views_candidate.js`, `views_hr_company.js`, `views_investigator_admin.js`, `app.js`) served directly by FastAPI with Light/Dark theme support and zero build-step friction.
2. **API Layer (`backend/app/routers/`)**: Versioned REST API under `/api/v1/` across 11 domain routers with Pydantic validation, OpenAPI/Swagger at `/docs`, HTTP-only session cookies, and security headers middleware.
3. **Domain Engines (`backend/app/services/`)**:
   - `document_engine.py` — Upload validation, quarantine scanner, PDF text/metadata parsing, Tesseract OCR fallback, 17-field extraction, anomaly checks.
   - `duplicate_engine.py` — 6-layer duplicate/similarity/conflict engine + unified diff comparator.
   - `credentials_service.py` — Ed25519 Verifiable Credential signing, canonical JSON hashing, public QR verification, expiration/revocation checks.
   - `pdf_generator.py` — ReportLab PDF offer letter generator.
4. **Data & Security Layer (`backend/app/core/`)**:
   - `database.py` & `migrations.py` — 31 normalized relational tables in SQLite (WAL mode, foreign keys enforced, thread-local re-entrant transactions, append-only triggers on `audit_events`).
   - `security.py` — `scrypt` password hashing, Fernet field-level encryption for salary columns, sliding-window rate limiting, login throttling, strict RBAC & organization isolation.
   - `audit.py` — Append-only audit events, security event logging, and user notifications.

## 2. Database Schema Overview (31 Tables)

- **Identity & Access**: `users`, `user_profiles`, `user_sessions`
- **Organizations**: `organizations`, `organization_domains`, `organization_members`, `organization_invitations`
- **Offers & Forensics**: `offers`, `offer_versions`, `documents`, `extracted_fields`, `document_fingerprints`, `verification_checks`
- **Issuer & Credentials**: `issuer_attestations`, `credentials`, `credential_status`
- **Compensation Privacy**: `compensation_requests`, `consent_grants`, `sharing_sessions`, `access_events`
- **Fraud & Registry**: `fraud_reports`, `evidence_items`, `investigations`, `investigation_notes`, `investigation_decisions`, `appeals`, `registry_entries`, `registry_evidence`
- **Platform Telemetry**: `notifications`, `security_events`, `audit_events`

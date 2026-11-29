# OfferTrust — Verified Recruitment Intelligence Platform

> **Proof over PDFs. Secure offers. Verified compensation. Accountable recruitment.**

OfferTrust is a full-stack recruitment trust and offer-verification platform built for **PromptWars 2026 (Codex Monarch Community)**. It connects **Candidates / Students**, **HR Professionals**, **Company Administrators**, **College Placement Coordinators**, **Fraud Investigators**, and **Platform Administrators** on a unified, cryptographically verifiable, privacy-preserving infrastructure.

---

## 1. The Problem & Our Solution

### Industry Problem
- **Unverifiable Offer Letters:** Static PDF offer letters can be altered or forged, leaving candidates exposed to recruitment scams and employers unable to verify competing offers reliably.
- **Invasive Compensation Verification:** Traditional counter-offer checks force candidates to forward entire offer PDFs, exposing confidential terms and unrelated employer identities.
- **Privacy Blind Spots in Campus Placements:** Placement cells need accurate placement analytics without exposing private student salaries or leaking data across institutions.
- **Unaccountable Blacklists:** Publishing unverified fraud allegations creates defamation risk and denies due process.

### How OfferTrust Solves It
1. **Proof over PDFs:** Automated PDF/OCR extraction and 6-layer duplicate analysis never grant `Verified` status on their own. Verification requires independent HR/issuer attestation, which mints an **Ed25519 Verifiable Credential** verifiable via public QR without exposing salary or candidate PII.
2. **Privacy over Exposure:** Candidates grant field-level, time-bounded, revocable consent (`Other Offer Exists`, `Company`, `Designation`, `Annual CTC`, `Fixed Pay`, `Variable Pay`, `Joining Bonus`, `Joining Date`, `Offer Status`). Placement Coordinators are strictly isolated by college and cannot access raw offer PDFs.
3. **Evidence over Allegations:** Fraud reports enter private investigation workflows with SHA-256 evidence hashing, reasoned investigator decisions, Super Admin publication controls, and formal appeal rights.

---

## 2. Core Platform Capabilities

- **6 Role-Isolated Portals:** Dedicated dashboards, navigation, and backend RBAC enforcement for Candidate/Student, HR Professional, Company Administrator, Placement Coordinator, Fraud Investigator, and Super Admin.
- **Independent Verification vs. Offer Lifecycle:**
  - *Verification Status:* `Pending Verification`, `Verified`, `Rejected`, `Expired`, `Revoked`, `Suspicious Review`.
  - *Offer Lifecycle:* `Offered`, `Accepted`, `Declined`, `Withdrawn`, `Joined` — tracked in an immutable `offer_status_history` timeline.
- **Intelligent Document & Duplicate Engine:** Magic-byte validation, active-payload quarantine, SHA-256 hashing, `pdfplumber` + Tesseract OCR extraction, 17-field validation, 6-layer duplicate/similarity detection (`same_template` is **not** flagged as fraud), company-issued record comparison, and structured verification explanations.
- **Consent-Based Compensation Exchange:** Granular field-level backend filtering, one-time or time-bounded expiry, watermarked disclosures, access audit logs, and instant revocation.
- **Placement Coordinator & Transparency Analytics:** College-isolated metrics, company-wise and role-wise distributions, cohort-protected salary trends, verification/fraud alerts, student consent toggle, and CSV export.
- **Fraud Workbench & Trust Registry:** Evidence uploads with SHA-256 hashes, party clarifications, side-by-side Diff Comparator, interactive SVG Fraud Relationship Graph, appeals, and registry correction/removal history.

---

## 3. Architecture & Technology Stack

| Layer | Technologies & Implementation |
| :--- | :--- |
| **API & Backend** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, modular domain routers under `/api/v1/` |
| **Cryptography & Security** | `scrypt` password hashing, SHA-256 `HttpOnly` sessions, Fernet field-level salary encryption, Ed25519 Verifiable Credentials, CSP & security headers, single-use password reset tokens |
| **Document Intelligence** | `pdfplumber`, `pypdf`, `pytesseract` (Tesseract OCR), `Pillow` (64-bit dHash perceptual hashing), `numpy`, `reportlab` |
| **Database** | SQLite in WAL mode with `PRAGMA foreign_keys = ON`, thread-local re-entrant transactions, versioned migrations, and append-only `audit_events` triggers |
| **Frontend** | Zero-build ES-Module SPA (`frontend/`) with native `<dialog>` modals, SVG charts, Light/Dark `color-scheme` support, skip-links, and responsive mobile navigation |

---

## 4. Running the Application

### Local Startup (Windows)
```powershell
.\start.ps1
```

### Local Startup (Manual)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PYTHONPATH = "$PWD\backend"
.\.venv\Scripts\python.exe scripts/demo_cli.py seed
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --app-dir backend
```

### Docker Compose
```bash
docker compose up --build
```

### Render Deployment (Blueprint / Docker)
- Includes `render.yaml` and `Dockerfile` configured with `healthCheckPath: /api/v1/health`, dynamic `$PORT` binding, `RENDER_EXTERNAL_URL` detection, `OFFERTRUST_ENV=production`, and `OFFERTRUST_AUTO_SEED=1`.
- Connect the repository as a **Blueprint** or **Docker Web Service** in the Render Dashboard to deploy live over HTTPS.

### Local Endpoints
- **Web Application:** `http://127.0.0.1:8000`
- **REST API Base:** `http://127.0.0.1:8000/api/v1`
- **OpenAPI / Swagger Docs:** `http://127.0.0.1:8000/docs`

---

## 5. Demo Accounts & Safe Reset

All seeded accounts, organizations, colleges, and offers are clearly labelled **synthetic demonstration data**.

| Role | Email | Password |
| :--- | :--- | :--- |
| **Candidate / Student 1 (OIST Demo)** | `candidate@demo.offertrust.local` | `OfferTrust!Cand2026` |
| **Candidate / Student 2 (OIST Demo)** | `candidate2@demo.offertrust.local` | `OfferTrust!Cand2026` |
| **Placement Coordinator (OIST Demo)** | `coordinator@oist-demo.edu.example` | `OfferTrust!Place2026` |
| **Placement Coordinator (Apex Demo)** | `coordinator@apex-demo.edu.example` | `OfferTrust!Place2026` |
| **HR Professional (Northstar)** | `hr@northstar-tech.example` | `OfferTrust!HR2026` |
| **HR Professional (Vertex)** | `hr@vertex-digital.example` | `OfferTrust!HR2026` |
| **Company Admin (Northstar)** | `admin@northstar-tech.example` | `OfferTrust!Comp2026` |
| **Fraud Investigator** | `investigator@demo.offertrust.local` | `OfferTrust!Inv2026` |
| **Platform Super Admin** | `superadmin@demo.offertrust.local` | `OfferTrust!Super2026` |

Reset only synthetic demo records (`is_demo = 1`) while preserving non-demo user accounts and append-only audit logs:
```powershell
.\.venv\Scripts\python.exe scripts/demo_cli.py reset --yes
```

---

## 6. Automated Test Suite

Run all 31 automated security, acceptance, integration, and audit tests:
```powershell
.\.venv\Scripts\python.exe -m unittest tests/test_security_audit.py tests/test_acceptance_suite.py tests/test_promptwars_integration.py tests/test_audit_gaps.py -v
```

---

## 7. Known Limitations

- Local development runs over HTTP on `127.0.0.1:8000`; production deployments should run behind HTTPS with `OFFERTRUST_ENV=production`.
- DNS TXT verification includes an offline prototype simulation flag, and upload scanning uses magic-byte + heuristic signature checks rather than live ClamAV.
- Scanned-image OCR fallback requires `tesseract` and `pdftoppm` on `PATH` (included in `Dockerfile`; searchable PDFs work standalone via `pdfplumber`).

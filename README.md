# OfferTrust — Verified Recruitment Intelligence Platform (PromptWars 2026)

> **"Proof over PDFs. Secure offers. Verified compensation. Accountable recruitment."**

OfferTrust is a full-stack recruitment verification and trust infrastructure built for **PromptWars 2026 (Codex Monarch Community)**. It connects **Candidates / Students**, **HR Professionals**, **Company Administrators**, **College Placement Coordinators**, **Fraud Investigators**, and **Platform Administrators** on one cryptographically verified, privacy-preserving platform.

---

## 1. Problem Statement & Solution

### The Problem
- **Unverifiable PDFs:** Static offer letter PDFs are trivial to alter or forge; candidates and recruiters have no reliable way to verify authenticity without manual phone/email checks.
- **Invasive Compensation Verification:** HR teams verifying competing offers often ask candidates to forward entire offer PDFs, exposing unrelated company identities, bonuses, and private terms.
- **Blind Placement Reporting:** College placement cells need accurate placement progress without violating student salary privacy or exposing data across institutions.
- **Unaccountable Blacklists:** Fraud reporting tools that publish unverified allegations create defamation risks and lack due process.

### The OfferTrust Solution
1. **Proof over PDFs:** Automated OCR/PDF extraction and 6-layer duplicate checks never grant `Verified` status alone. Verification requires independent HR/issuer attestation, which mints a tamper-evident **Ed25519 Verifiable Credential** verifiable via public QR without exposing salary or candidate PII.
2. **Privacy over Exposure:** Candidates control field-level, time-bounded, revocable consent grants (`has_other_offer`, `company_name`, `designation`, `annual_ctc`, `base_salary`, `variable_comp`, `joining_bonus`, `joining_date`, `lifecycle_status`). Placement Coordinators are strictly isolated by institution and cannot access raw offer PDFs.
3. **Evidence over Allegations:** Fraud reports enter private investigation queues with SHA-256 evidence hashing, formal investigator decisions, Super Admin publication gates, and full appeal rights.

---

## 2. Main Features

- **6 Role-Isolated Portals:** Candidate / Student, HR Professional, Company Administrator, Placement Coordinator, Fraud Investigator, and Super Admin.
- **Separate Verification vs. Offer Lifecycle:**
  - *Verification Status:* `Pending Verification`, `Verified`, `Rejected`, `Expired`, `Revoked`, `Suspicious Review`.
  - *Offer Lifecycle:* `Offered`, `Accepted`, `Declined`, `Withdrawn`, `Joined` — with immutable `offer_status_history`.
- **Intelligent Offer Verification Engine:** Magic-byte validation, active-content quarantine, SHA-256 hashing, `pdfplumber` + Tesseract OCR extraction, 17-field validation, 6-layer duplicate/similarity checks (`same_template` is **not** flagged as fraud), company-issued record comparison, and structured verification explanations.
- **Consent-Based Compensation Exchange:** Granular field-level permissions, one-time or time-bounded expiry, watermarked disclosures, access audit logs, and instant revocation.
- **Placement Coordinator Portal:** Institution-isolated metrics, company-wise and role-wise counts, cohort-protected salary trends, verification/fraud alerts, student consent toggle, and CSV report export.
- **Fraud Workbench & Trust Registry:** Evidence uploads with SHA-256 hashes, party clarifications, side-by-side document diff comparator, interactive SVG Fraud Relationship Graph, appeals, and correction/removal history.

---

## 3. Technology Stack & Architecture

- **Backend:** Python 3.11+, FastAPI, Uvicorn, Pydantic, `cryptography` (Fernet field encryption + Ed25519 signatures), `pdfplumber`, `pypdf`, `pytesseract`, `Pillow`, `reportlab`, `numpy`.
- **Database:** SQLite (WAL mode, `PRAGMA foreign_keys = ON`, thread-local re-entrant transactions, versioned migrations in `backend/app/core/migrations.py`, append-only `audit_events` triggers).
- **Frontend:** Modular ES-Module SPA (`frontend/index.html`, `styles.css`, `api.js`, `components.js`, `views_*.js`, `app.js`) served directly by FastAPI with native `<dialog>` modals, SVG charts, and Light/Dark theme support.

---

## 4. Installation & Local Startup

### Option A: Windows Single-Command Startup
```powershell
.\start.ps1
```

### Option B: Manual Setup (Windows / macOS / Linux)
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Run database migrations, seed synthetic demo data, and start the server:
```powershell
$env:PYTHONPATH = "$PWD\backend"
python scripts/demo_cli.py seed
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --app-dir backend
```

### Option C: Docker Compose
```bash
docker compose up --build
```

### Option D: Deploy to Render (Blueprint / Docker)
1. Push this repository to GitHub (already configured via `render.yaml` + `Dockerfile`).
2. In the [Render Dashboard](https://dashboard.render.com), click **New +** → **Blueprint** (or **Web Service** → **Docker**), and select your GitHub repository.
3. Render automatically reads `render.yaml` (Docker runtime with Tesseract OCR & Poppler, health check at `/api/v1/health`, `OFFERTRUST_ENV=production`, `OFFERTRUST_AUTO_SEED=1`, and dynamic `$PORT` binding).
4. *(Optional)* For persistent SQLite storage across redeploys on a paid Render plan, attach a Disk mounted at `/app/backend/storage` and set `OFFERTRUST_STORAGE_DIR=/app/backend/storage`. On the free plan, OfferTrust automatically migrates and seeds synthetic demo data on every startup.

### Local URLs
- **Frontend Web App:** `http://127.0.0.1:8000`
- **Backend REST API:** `http://127.0.0.1:8000/api/v1`
- **Swagger / OpenAPI Docs:** `http://127.0.0.1:8000/docs`

---

## 5. Environment Variables (`.env.example`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `OFFERTRUST_ENV` | `development` | Set to `production` behind HTTPS to enforce `Secure` cookies and hide dev reset tokens. |
| `OFFERTRUST_HOST` / `PORT` | `127.0.0.1` / `8000` | Server bind address and port. |
| `OFFERTRUST_DB_PATH` | `./backend/storage/offertrust.db` | SQLite database path. |
| `OFFERTRUST_STORAGE_DIR` | `./backend/storage` | Private storage for uploads, quarantine, generated PDFs, and keys. |
| `OFFERTRUST_AUTO_SEED` | `1` | Auto-seed synthetic demo data on startup (`1` = enabled, `0` = disabled). |
| `OFFERTRUST_MASTER_KEY` | *(auto-generated)* | 32-byte URL-safe base64 Fernet key (auto-generated in `storage/keys/master.key` in dev). |
| `OFFERTRUST_MIN_COHORT_SIZE` | `3` | Minimum cohort size before anonymized salary intelligence is displayed. |

---

## 6. Synthetic Demo Accounts & Safe Demo Reset

> **All pre-seeded accounts, organizations, colleges, and offers are clearly labelled synthetic demonstration data.**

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

### Pre-Seeded Demo Scenarios
- **Scenario A (Genuine Verified Offer):** `NS-2026-1001` (Northstar → Aarav Mehta, `Verified` + Ed25519 QR credential, `Accepted`).
- **Scenario B & C (Altered Compensation / Duplicate):** `NS-2026-1001` candidate upload with altered CTC (`3600000` vs `2400000`), flagged `Suspicious Review` with explanation.
- **Scenario D (Similar Legitimate Template):** `NS-2026-1002` (Northstar → Priya Nair, distinct Offer ID) classified `same_template` and **not** flagged as fraud.
- **Scenario E (Consent-Based Compensation Sharing):** Active grant + pending request from Vertex HR (`hr@vertex-digital.example`) for Aarav Mehta.
- **Scenario F (Fraud Report & Registry):** `FR-DEMO-9001` (`northstar-careers-pay.example`) investigated and published as `REG-DEMO-001`.
- **Scenario G (Placement Coordinator):** `OIST-DEMO` has 2 students (`OIST2026CS001` consented, `OIST2026CS002` protected), isolated from `APEX-DEMO`.

### Safe Demo Reset Command
Deletes **only** synthetic demo records (`is_demo = 1`) while preserving any non-demo user accounts (`is_demo = 0`) and append-only `audit_events`, then re-seeds:
```powershell
python scripts/demo_cli.py reset --yes
```

---

## 7. Live 3–5 Minute Demo Walkthrough

1. **Public Landing & Problem (`/`):** Introduce "Proof over PDFs" and open `#/verify` to show privacy-preserving QR verification.
2. **Candidate Portal (`candidate@demo.offertrust.local`):** View Dashboard KPIs/donuts → open **My Offers & Compare** → compare `NS-2026-1001` vs `VX-2026-2001` → click **Details** on `NS-2026-1001` to show separate Verification vs. Lifecycle status and activity timeline.
3. **Upload & Verification Engine (`#/candidate/upload`):** Upload `backend/storage/generated/demo_NS-2026-1001.pdf` (exact duplicate) or a new offer PDF to demonstrate SHA-256 hashing, 17-field extraction, and structured verification explanation.
4. **HR Verification (`hr@northstar-tech.example`):** Open **Inbox & Multi-Offer Check** → confirm pending attestation `NS-2026-1009` to mint an Ed25519 credential.
5. **Consent-Based Compensation Sharing (`candidate@demo.offertrust.local` → `hr@vertex-digital.example`):** Candidate approves only `has_other_offer` + `designation` on the pending Vertex request → Vertex HR views only those fields → Candidate clicks **Revoke** → HR's subsequent view is denied (`403`).
6. **Placement Coordinator (`coordinator@oist-demo.edu.example`):** Show `OIST-DEMO` placement overview, company/role groupings, masked CTC for `Priya Nair` (`Protected (Consent Required)`), and CSV export.
7. **Fraud Investigator & Registry (`investigator@demo.offertrust.local` & `superadmin@demo.offertrust.local`):** Show case `FR-DEMO-9001`, Side-by-Side Diff Comparator, Fraud Relationship Graph, and Super Admin Trust Registry governance (`REG-DEMO-001`).

---

## 8. Running Tests

```powershell
.\.venv\Scripts\python.exe -m unittest tests/test_security_audit.py tests/test_acceptance_suite.py tests/test_promptwars_integration.py tests/test_audit_gaps.py -v
```

---

## 9. Security & Privacy Summary

- `scrypt` password hashing, SHA-256 hashed `HttpOnly` session cookies, login throttling, and single-use time-limited password reset tokens.
- Backend RBAC + IDOR/BOLA guards (`assert_org_membership`, `assert_institution_membership`, field-level consent filtering, post-verification offer tamper protection).
- Fernet encryption at rest for salary columns (`annual_ctc_enc`, `base_salary_enc`, `variable_comp_enc`, `joining_bonus_enc`), Ed25519 credential signing, and SQLite append-only `audit_events` triggers.

## 10. Known Limitations

- Local prototype runs over HTTP on `127.0.0.1:8000` (production requires HTTPS reverse proxy + `OFFERTRUST_ENV=production`).
- DNS TXT verification includes a local simulation flag for offline evaluation; upload scanning uses magic-byte + heuristic signatures rather than live ClamAV.
- Image/scanned-PDF OCR fallback requires `tesseract` and `pdftoppm` on the host `PATH` (searchable PDFs work standalone via `pdfplumber`).

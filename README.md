# OfferTrust — Verified Recruitment Intelligence Platform

> **Proof over PDFs. Secure offers. Verified compensation. Accountable recruitment.**

OfferTrust is an enterprise-grade recruitment trust and cryptographic offer-verification platform developed for **PromptWars 2026**, organized by **Codex Monarch** in association with **Hack2Skill** under the **Build with AI** initiative and **Google for Developers** ecosystem.

The platform provides a unified, privacy-preserving infrastructure connecting **Candidates & Students**, **HR Professionals**, **Company Administrators**, **College Placement Cells**, **Fraud Investigators**, and **Platform Super Admins**.

---

## 1. Hackathon Context & Problem Statement

* **Event:** PromptWars 2026 (Codex Monarch × Hack2Skill)
* **Theme:** Generative AI & Intelligent Trust Systems
* **Core Challenge:** Eliminate fraudulent job offers, unverified compensation claims, placement leakages, and unaccountable recruitment blacklists through verifiable intelligence and privacy-first engineering.

### The Industry Challenge
* **Unverifiable Offer Letters:** Static PDF offer letters are trivially edited or forged, exposing candidates to job scams and leaving employers unable to authenticate competing offers.
* **Invasive Compensation Verification:** Candidates are routinely pressured to forward entire confidential offer letters to prove compensation numbers, leaking employer identities and non-public terms.
* **Privacy Blind Spots in Campus Placements:** College placement cells require trustworthy hiring records without exposing individual student salaries or compromising inter-institution data boundaries.
* **Unaccountable Blacklists:** Public name-and-shame fraud registers create defamation risks and lack verifiable audit trails or due process.

### The OfferTrust Solution
1. **Proof over PDFs:** Multi-pass PDF and OCR extraction combined with a 6-layer duplicate analysis engine. Verification requires independent HR/issuer attestation, which mints a tamper-proof **Ed25519 Verifiable Credential** verifiable via public QR without exposing private compensation or personal identity.
2. **Consent-Driven Compensation Exchange:** Candidates grant field-level, time-bounded, revocable consent (`Other Offer Exists`, `Company`, `Designation`, `Annual CTC`, `Fixed Pay`, `Variable Pay`, `Joining Bonus`, `Joining Date`, `Offer Status`). Placement cells are strictly isolated and never see raw documents.
3. **Evidence-Backed Trust Registry:** Fraud allegations require cryptographic evidence hashing (SHA-256), investigator review workbenches, side-by-side diffing, and formal appeal workflows before any public registry entry is approved.

---

## 2. Core Platform Capabilities

* **6 Dedicated Role Portals:** Purpose-built workflows, navigational hierarchies, and backend RBAC for Candidates, HR Teams, Corporate Administrators, Placement Coordinators, Fraud Investigators, and Platform Super Admins.
* **Decoupled Verification & Offer Lifecycles:**
  * *Verification Status:* `Pending Verification`, `Verified`, `Rejected`, `Expired`, `Revoked`, `Suspicious Review`.
  * *Offer Lifecycle:* `Offered`, `Accepted`, `Declined`, `Withdrawn`, `Joined` — preserved in an immutable audit timeline.
* **Intelligent Document & Duplicate Analysis:** Magic-byte validation, active-payload quarantine, SHA-256 fingerprinting, layout analysis, 17-field schema extraction, and 6-layer duplicate detection (legitimate similar templates are differentiated from altered duplicates).
* **Zero-Knowledge Compensation Sharing:** Watermarked, time-expiring disclosure links with one-time view controls, granular field selection, and access auditing.
* **Placement Cell Analytics:** Institution-isolated cohort analytics, role/company distributions, median salary benchmarks with small-cohort privacy masking, and instant CSV exports.
* **Investigation Workbench & SVG Relationship Graph:** Case management with multi-party clarifications, evidence hashing, side-by-side offer comparison, and interactive fraud association visualization.

---

## 3. Architecture & Security Engineering

| Domain | Architecture & Safeguards |
| :--- | :--- |
| **API Architecture** | FastAPI modular domain routers (`/api/v1/`), lifespan context management, strict Pydantic v2 schemas |
| **Data & Storage** | SQLite in Write-Ahead Logging (WAL) mode with strict foreign key constraints, connection-level transaction boundaries, and append-only database triggers |
| **Cryptographic Integrity** | Ed25519 digital signatures, `scrypt` key derivation for credentials, Fernet field-level encryption for sensitive salary fields, and SHA-256 evidence hashing |
| **Web Security** | Strict Content Security Policy (CSP), Permissions Policy, `HttpOnly` SameSite session management, in-memory rate-limiting with store pruning, and IDOR prevention |
| **Client-Side UX** | Responsive, zero-build modern ES Modules with semantic accessibility (`.skip-link`, `aria-current`), native `<dialog>` modals, SVG data visualizations, and system theme adaptability |

---

## 4. Demonstration Personas

The platform includes reproducible synthetic demonstration accounts for every role:

| Persona | Role | Synthetic Demo Email |
| :--- | :--- | :--- |
| **Candidate / Student (OIST)** | Candidate | `candidate@demo.offertrust.local` |
| **Candidate / Student (Apex)** | Candidate | `candidate2@demo.offertrust.local` |
| **Placement Coordinator (OIST)** | Placement Cell | `coordinator@oist-demo.edu.example` |
| **Placement Coordinator (Apex)** | Placement Cell | `coordinator@apex-demo.edu.example` |
| **HR Talent Lead (Northstar)** | HR Professional | `hr@northstar-tech.example` |
| **HR Talent Lead (Vertex)** | HR Professional | `hr@vertex-digital.example` |
| **Company Administrator (Northstar)** | Corporate Admin | `admin@northstar-tech.example` |
| **Lead Fraud Investigator** | Investigator | `investigator@demo.offertrust.local` |
| **Platform Super Administrator** | Super Admin | `superadmin@demo.offertrust.local` |

*(All demonstration accounts are seeded with test credentials `OfferTrust!<Role>2026` and can be safely reset without affecting live accounts or historical audit records).*

---

## 5. Trust & Compliance Highlights

* **Privacy by Design:** Strict tenant isolation ensures placement cells and corporate recruiters cannot access records outside their authorized boundaries.
* **Immutable Audit Trail:** All credential creations, verification requests, consent grants, and status changes are permanently recorded in an append-only audit ledger.
* **Defense in Depth:** Multi-tiered defense combines file-level signature validation, server-side payload sanitation, rate limiting, and cryptographic verification tokens.

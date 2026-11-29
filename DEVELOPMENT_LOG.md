# OfferTrust — Development & QA Log (v1.1.0 — PromptWars 2026 Edition)

## Phase 1 (Base Platform) + Phase 2 (PromptWars 2026 Official Extensions)

### Completed Features
1. **Placement Coordinator Role & College-Level Isolation (`0002_promptwars_extensions`, `/api/v1/placement`)**:
   - Added `institutions` and `institution_members` tables, `placement_coordinator` RBAC role, and `assert_institution_membership()` guard blocking cross-college access (`403 Forbidden` + `security_events`).
   - Built Placement Overview, Authorized Student Records (never exposing raw offer PDFs; masking compensation unless institutional policy + student consent allow), Authorized Fraud Alerts, and downloadable CSV Placement Report (`/api/v1/placement/export-csv`).
2. **Complete Offer Lifecycle Management (`offer_status_history`, `POST /api/v1/offers/{id}/lifecycle`)**:
   - Strictly separated Verification Status (`pending_issuer_verification`, `verified`, `rejected`, `expired`, `revoked`) from Offer Lifecycle (`offered`, `accepted`, `declined`, `withdrawn`, `joined`).
   - Role-validated transitions with immutable `offer_status_history` (previous status, new status, actor, timestamp, reason, evidence ref) and automatic in-app notifications.
3. **Multiple Offer Management & Side-by-Side Comparison**:
   - Filterable, sortable Candidate **My Offers** workspace with multi-offer comparison table clearly labelling **Issuer-Verified** vs **Candidate-Entered / Unverified** fields.
4. **HR Multi-Offer Verification Workflow (`/api/v1/compensation`)**:
   - Supports requesting verification by `candidate_email` or `offer_id` with granular permissions including `has_other_offer`, `company_name`, `designation`, `annual_ctc`, `base_salary`, `variable_comp`, `lifecycle_status`, and `joining_date`.
   - `has_other_offer` reveals strictly boolean existence without exposing company identity, salary, or offer PDFs unless explicitly approved.
5. **Company Offer Record Management**:
   - Enforces unique `offer_code` per organization (`409 Conflict` on duplicates), version history, lifecycle updates (`withdrawn` / `joined`), and revocation.
6. **Transparency & Placement Analytics Dashboard (`/api/v1/analytics/transparency`)**:
   - Role-tailored views for Candidate, HR, Company Admin, Placement Coordinator, and Super Admin with cohort-size privacy suppression and clear synthetic demo labels.
7. **In-App Notification Centre & Expanded Trust Registry**:
   - Backend-triggered notifications across all 12 lifecycle/verification/consent/fraud/appeal events, Topbar unread counter, mark-all-read endpoint, and expanded Trust Registry categories (`candidate`, `hr_professional`, `company`, `recruitment_domain`, `recruitment_campaign`).

## Bugs Discovered & Fixes Applied
- **Bug #1**: Nested SQLite write lock (`database is locked`) when creating notifications inside active DB transactions → Fixed via thread-local re-entrant transaction context manager in `database.py`.
- **Bug #2**: Duplicate engine precedence flagging distinct Offer IDs under a shared company template as `suspected_modification` → Fixed in `duplicate_engine.py` so `exact_duplicate` takes precedence for byte-identical files and distinct Offer IDs classify as `same_template`.

## Tests Executed & Actual Results
Executed `python3 -m unittest tests/test_acceptance_suite.py tests/test_promptwars_integration.py -v`:
- **Base Acceptance & Security Suite (`tests/test_acceptance_suite.py`)**: 12/12 test methods (all 18 original acceptance & security tests + append-only audit trigger) — **PASSED**.
- **PromptWars 2026 Integration Suite (`tests/test_promptwars_integration.py`)**:
  - `test_complete_17_step_promptwars_workflow` (all 17 official PromptWars 2026 acceptance steps + college-level isolation + CSV export + Transparency Dashboard + notifications) — **PASSED**.
  - `test_duplicate_offer_id_prevented_within_same_organization` — **PASSED**.
- **Total**: **14/14 test methods PASSED in 9.60s (0 failures, 0 errors)**.

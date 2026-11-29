# OfferTrust — Security Architecture & Threat Controls

## 1. Authentication & Session Security
- **Password Hashing**: Memory-hard `scrypt` (`N=16384, r=8, p=1`, 16-byte random salt per user, constant-time `hmac.compare_digest`).
- **Sessions**: Cryptographically random 256-bit bearer tokens stored only as SHA-256 hashes in `user_sessions`, delivered via `HttpOnly; SameSite=Lax` cookies with configurable expiration and individual session revocation.
- **Brute-Force Defense**: Per-email/IP login throttling (locks after 5 failed attempts for 15 minutes) plus sliding-window rate limiting on registration and password reset.

## 2. Authorization & Isolation
- **Strict Backend RBAC**: Every protected `/api/v1/` endpoint verifies the authenticated session, role (`candidate`, `hr`, `company_admin`, `investigator`, `super_admin`), resource ownership, and organization membership (`assert_org_membership`). Unauthorized attempts return `403 Forbidden` and write a `high` severity row to `security_events`.
- **Field-Level Compensation Authorization**: `GET /api/v1/compensation/consents/{id}` dynamically filters decrypted offer salary fields strictly against `consent_grants.allowed_fields_json`, enforces expiration/revocation/one-time view limits, and records every granted or denied attempt in `access_events`.

## 3. Cryptography & Data Protection
- **Field-Level Encryption**: `annual_ctc_enc`, `base_salary_enc`, `variable_comp_enc`, and `joining_bonus_enc` are encrypted at rest using Fernet (AES-128-CBC + HMAC-SHA256). The master key is stored outside source control (`backend/storage/keys/master.key` or `OFFERTRUST_MASTER_KEY` env var).
- **Verifiable Credentials**: Signed using asymmetric **Ed25519** (`backend/storage/keys/ed25519_private.pem`) over canonical sorted JSON. Any post-issuance modification fails cryptographic verification immediately. Public QR endpoints never expose compensation or candidate PII.

## 4. Upload Security & Audit Immutability
- **Upload Gate**: Enforces extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`), magic-byte MIME verification, 10 MB size ceiling, filename sanitization, and active payload quarantine (`/JavaScript`, `/Launch`, `/OpenAction`, `MZ`, `ELF`, EICAR) into `backend/storage/quarantine/`.
- **Append-Only Audit Trail**: Database triggers (`prevent_audit_update`, `prevent_audit_delete`) abort any `UPDATE` or `DELETE` against `audit_events`.

## 5. Production Hardening Checklist (Outside Local Prototype)
- Deploy behind HTTPS (Caddy/Nginx reverse proxy) and set `Secure` flag on session cookies.
- Store `OFFERTRUST_MASTER_KEY` and Ed25519 private keys in a dedicated KMS/HSM.
- Migrate SQLite to PostgreSQL with Alembic and integrate live ClamAV + `dnspython` TXT verification.

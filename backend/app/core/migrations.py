"""Versioned database migrations for OfferTrust (34+ normalized relational tables, including PromptWars 2026 extensions)."""
from __future__ import annotations

from app.core.database import get_db
from app.core.security import utc_now_iso

MIGRATIONS: list[tuple[str, str, str]] = [
    (
        "0001_initial_schema",
        "Create all core OfferTrust tables, indexes, constraints, and append-only audit triggers",
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('candidate','hr','company_admin','placement_coordinator','investigator','super_admin')),
            is_active INTEGER NOT NULL DEFAULT 1,
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            deleted_at TEXT
        );

        CREATE TABLE IF NOT EXISTS user_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
            phone TEXT,
            location TEXT,
            headline TEXT,
            years_experience REAL DEFAULT 0,
            current_designation TEXT,
            linkedin_url TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS user_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            ip_address TEXT,
            user_agent TEXT,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);

        CREATE TABLE IF NOT EXISTS organizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            legal_entity_name TEXT NOT NULL,
            official_website TEXT NOT NULL,
            email_domain TEXT NOT NULL UNIQUE,
            business_description TEXT,
            registration_reference TEXT,
            verification_status TEXT NOT NULL DEFAULT 'pending_review'
                CHECK(verification_status IN ('pending_review','domain_verified','legal_reviewed','identity_confirmed','suspended')),
            domain_verified INTEGER NOT NULL DEFAULT 0,
            legal_reviewed INTEGER NOT NULL DEFAULT 0,
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_by INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            deleted_at TEXT
        );

        CREATE TABLE IF NOT EXISTS organization_domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            domain TEXT NOT NULL,
            challenge_token TEXT NOT NULL UNIQUE,
            txt_record_host TEXT NOT NULL,
            txt_record_value TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','verified','failed')),
            verified_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_org_domains_org ON organization_domains(organization_id);

        CREATE TABLE IF NOT EXISTS organization_members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK(role IN ('company_admin','hr','signatory')),
            permissions_json TEXT NOT NULL DEFAULT '{}',
            is_authorized_signatory INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            UNIQUE(organization_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS organization_invitations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            invited_email TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('company_admin','hr','signatory')),
            token TEXT NOT NULL UNIQUE,
            invited_by INTEGER NOT NULL REFERENCES users(id),
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','revoked','expired')),
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS offers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            offer_code TEXT NOT NULL,
            candidate_id INTEGER REFERENCES users(id),
            candidate_name TEXT NOT NULL,
            candidate_email TEXT,
            organization_id INTEGER REFERENCES organizations(id),
            company_name TEXT NOT NULL,
            designation TEXT NOT NULL,
            department TEXT,
            work_location TEXT,
            issue_date TEXT,
            joining_date TEXT,
            annual_ctc_enc TEXT,
            base_salary_enc TEXT,
            variable_comp_enc TEXT,
            joining_bonus_enc TEXT,
            benefits_text TEXT,
            signatory_name TEXT,
            signatory_designation TEXT,
            company_contact TEXT,
            experience_band TEXT DEFAULT 'Mid (3-5 yrs)',
            source_type TEXT NOT NULL DEFAULT 'candidate_upload' CHECK(source_type IN ('candidate_upload','hr_issued')),
            overall_status TEXT NOT NULL DEFAULT 'processing'
                CHECK(overall_status IN ('processing','pending_issuer_verification','pending_verification','partially_verified','verified','suspicious_review_required','not_verified','rejected','revoked','expired')),
            lifecycle_status TEXT NOT NULL DEFAULT 'offered'
                CHECK(lifecycle_status IN ('draft','offered','accepted','declined','withdrawn','joined','issued','verified','amended','revoked','expired','superseded')),
            current_version INTEGER NOT NULL DEFAULT 1,
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            deleted_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_offers_candidate ON offers(candidate_id);
        CREATE INDEX IF NOT EXISTS idx_offers_org ON offers(organization_id);
        CREATE INDEX IF NOT EXISTS idx_offers_code ON offers(offer_code);

        CREATE TABLE IF NOT EXISTS offer_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            offer_id INTEGER NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
            version_number INTEGER NOT NULL,
            snapshot_json TEXT NOT NULL,
            change_reason TEXT,
            changed_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            UNIQUE(offer_id, version_number)
        );

        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            offer_id INTEGER REFERENCES offers(id) ON DELETE CASCADE,
            uploaded_by INTEGER NOT NULL REFERENCES users(id),
            original_filename TEXT NOT NULL,
            stored_filename TEXT NOT NULL,
            storage_path TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            sha256_hash TEXT NOT NULL,
            page_count INTEGER NOT NULL DEFAULT 1,
            extraction_method TEXT NOT NULL DEFAULT 'pdf_text',
            raw_text TEXT,
            normalized_text TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            malware_status TEXT NOT NULL DEFAULT 'clean' CHECK(malware_status IN ('clean','quarantined','suspicious')),
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_documents_sha256 ON documents(sha256_hash);
        CREATE INDEX IF NOT EXISTS idx_documents_offer ON documents(offer_id);

        CREATE TABLE IF NOT EXISTS extracted_fields (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            offer_id INTEGER NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
            field_name TEXT NOT NULL,
            extracted_value TEXT,
            confirmed_value TEXT,
            confidence REAL NOT NULL DEFAULT 0.0,
            extraction_source TEXT NOT NULL DEFAULT 'deterministic_regex',
            is_user_corrected INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_extracted_doc ON extracted_fields(document_id);

        CREATE TABLE IF NOT EXISTS document_fingerprints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL UNIQUE REFERENCES documents(id) ON DELETE CASCADE,
            sha256_hash TEXT NOT NULL,
            normalized_text_hash TEXT NOT NULL,
            perceptual_hash TEXT,
            structure_signature TEXT NOT NULL,
            token_vector_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_fp_sha ON document_fingerprints(sha256_hash);
        CREATE INDEX IF NOT EXISTS idx_fp_norm ON document_fingerprints(normalized_text_hash);

        CREATE TABLE IF NOT EXISTS verification_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            offer_id INTEGER NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
            document_id INTEGER REFERENCES documents(id) ON DELETE CASCADE,
            document_integrity_status TEXT NOT NULL,
            digital_signature_status TEXT NOT NULL,
            issuer_confirmation_status TEXT NOT NULL,
            duplicate_detection_status TEXT NOT NULL,
            field_confidence_avg REAL NOT NULL DEFAULT 0.0,
            anomalies_json TEXT NOT NULL DEFAULT '[]',
            duplicate_matches_json TEXT NOT NULL DEFAULT '[]',
            summary_notes TEXT,
            checked_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS issuer_attestations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            offer_id INTEGER NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
            organization_id INTEGER NOT NULL REFERENCES organizations(id),
            requested_by INTEGER NOT NULL REFERENCES users(id),
            reviewed_by INTEGER REFERENCES users(id),
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','confirmed','rejected','revoked')),
            confirmed_fields_json TEXT NOT NULL DEFAULT '{}',
            remarks TEXT,
            requested_at TEXT NOT NULL,
            decided_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_attest_org ON issuer_attestations(organization_id);
        CREATE INDEX IF NOT EXISTS idx_attest_offer ON issuer_attestations(offer_id);

        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            credential_uid TEXT NOT NULL UNIQUE,
            offer_id INTEGER NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
            organization_id INTEGER NOT NULL REFERENCES organizations(id),
            attestation_id INTEGER REFERENCES issuer_attestations(id),
            issuer_did TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            canonical_hash TEXT NOT NULL,
            signature_b64 TEXT NOT NULL,
            public_key_b64 TEXT NOT NULL,
            algorithm TEXT NOT NULL DEFAULT 'Ed25519',
            issued_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            replaces_credential_uid TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_cred_uid ON credentials(credential_uid);

        CREATE TABLE IF NOT EXISTS credential_status (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            credential_id INTEGER NOT NULL UNIQUE REFERENCES credentials(id) ON DELETE CASCADE,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked','expired','superseded')),
            revocation_reason TEXT,
            updated_by INTEGER REFERENCES users(id),
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS compensation_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            offer_id INTEGER NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
            candidate_id INTEGER NOT NULL REFERENCES users(id),
            requester_id INTEGER NOT NULL REFERENCES users(id),
            requester_org_id INTEGER NOT NULL REFERENCES organizations(id),
            requested_fields_json TEXT NOT NULL,
            purpose TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','expired')),
            created_at TEXT NOT NULL,
            responded_at TEXT
        );

        CREATE TABLE IF NOT EXISTS consent_grants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id INTEGER REFERENCES compensation_requests(id),
            offer_id INTEGER NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
            candidate_id INTEGER NOT NULL REFERENCES users(id),
            recipient_id INTEGER NOT NULL REFERENCES users(id),
            recipient_org_id INTEGER NOT NULL REFERENCES organizations(id),
            purpose TEXT NOT NULL,
            allowed_fields_json TEXT NOT NULL,
            access_mode TEXT NOT NULL CHECK(access_mode IN ('one_time','24h','7d','custom')),
            max_views INTEGER,
            views_used INTEGER NOT NULL DEFAULT 0,
            start_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked','expired','consumed')),
            revoked_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_consent_candidate ON consent_grants(candidate_id);
        CREATE INDEX IF NOT EXISTS idx_consent_recipient ON consent_grants(recipient_id);

        CREATE TABLE IF NOT EXISTS sharing_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            consent_grant_id INTEGER NOT NULL REFERENCES consent_grants(id) ON DELETE CASCADE,
            share_token TEXT NOT NULL UNIQUE,
            watermark_text TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT
        );

        CREATE TABLE IF NOT EXISTS access_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            consent_grant_id INTEGER NOT NULL REFERENCES consent_grants(id) ON DELETE CASCADE,
            accessor_id INTEGER NOT NULL REFERENCES users(id),
            accessor_org_id INTEGER REFERENCES organizations(id),
            fields_accessed_json TEXT NOT NULL,
            purpose TEXT NOT NULL,
            access_result TEXT NOT NULL CHECK(access_result IN ('granted','denied_revoked','denied_expired','denied_unauthorized','denied_consumed')),
            ip_address TEXT,
            accessed_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS fraud_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_uid TEXT NOT NULL UNIQUE,
            reporter_id INTEGER NOT NULL REFERENCES users(id),
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            organization_name TEXT,
            organization_id INTEGER REFERENCES organizations(id),
            suspected_recruiter TEXT,
            suspected_domain TEXT,
            related_offer_id INTEGER REFERENCES offers(id),
            is_confidential INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'submitted'
                CHECK(status IN ('submitted','initial_review','evidence_requested','under_investigation','response_requested','substantiated','unsubstantiated','inconclusive','dismissed','appealed','closed')),
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS evidence_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_uid TEXT NOT NULL UNIQUE,
            report_id INTEGER NOT NULL REFERENCES fraud_reports(id) ON DELETE CASCADE,
            uploaded_by INTEGER NOT NULL REFERENCES users(id),
            evidence_type TEXT NOT NULL,
            original_filename TEXT NOT NULL,
            storage_path TEXT NOT NULL,
            sha256_hash TEXT NOT NULL,
            file_metadata_json TEXT NOT NULL DEFAULT '{}',
            version_number INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id INTEGER NOT NULL UNIQUE REFERENCES fraud_reports(id) ON DELETE CASCADE,
            assigned_investigator_id INTEGER REFERENCES users(id),
            priority TEXT NOT NULL DEFAULT 'medium' CHECK(priority IN ('low','medium','high','critical')),
            status TEXT NOT NULL DEFAULT 'initial_review'
                CHECK(status IN ('submitted','initial_review','evidence_requested','under_investigation','response_requested','substantiated','unsubstantiated','inconclusive','dismissed','appealed','closed')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS investigation_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            author_id INTEGER NOT NULL REFERENCES users(id),
            note_type TEXT NOT NULL DEFAULT 'internal' CHECK(note_type IN ('internal','party_request','party_response')),
            content TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS investigation_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            decided_by INTEGER NOT NULL REFERENCES users(id),
            outcome TEXT NOT NULL CHECK(outcome IN ('substantiated','unsubstantiated','inconclusive','dismissed')),
            reasoning TEXT NOT NULL,
            evidence_refs_json TEXT NOT NULL DEFAULT '[]',
            recommend_registry INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS appeals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            submitted_by INTEGER NOT NULL REFERENCES users(id),
            reason TEXT NOT NULL,
            supporting_details TEXT,
            status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','under_review','upheld','overturned')),
            resolution_notes TEXT,
            reviewed_by INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL,
            resolved_at TEXT
        );

        CREATE TABLE IF NOT EXISTS registry_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entry_uid TEXT NOT NULL UNIQUE,
            entity_type TEXT NOT NULL CHECK(entity_type IN ('candidate','hr_professional','company','recruitment_domain','recruitment_campaign','impersonating_domain','fake_campaign','fraudulent_job','scam_contact','fraud_pattern')),
            entity_name TEXT NOT NULL,
            entity_identifier TEXT NOT NULL,
            investigation_id INTEGER REFERENCES investigations(id),
            visibility_status TEXT NOT NULL DEFAULT 'private_investigation'
                CHECK(visibility_status IN ('private_investigation','restricted','no_public_label','published_warning','appealed','dismissed')),
            summary TEXT NOT NULL,
            decision_authority_id INTEGER REFERENCES users(id),
            approved_by_super_admin_id INTEGER REFERENCES users(id),
            decision_timestamp TEXT,
            review_date TEXT,
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS registry_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            registry_entry_id INTEGER NOT NULL REFERENCES registry_entries(id) ON DELETE CASCADE,
            evidence_item_id INTEGER REFERENCES evidence_items(id),
            reference_note TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'info',
            link_path TEXT,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id);

        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')),
            user_id INTEGER REFERENCES users(id),
            ip_address TEXT,
            details_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_id INTEGER REFERENCES users(id),
            actor_role TEXT,
            action TEXT NOT NULL,
            target_resource TEXT NOT NULL,
            target_id TEXT,
            result TEXT NOT NULL,
            correlation_id TEXT NOT NULL,
            context_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor_id);
        CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);

        CREATE TRIGGER IF NOT EXISTS prevent_audit_update
        BEFORE UPDATE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'audit_events is append-only and cannot be modified');
        END;

        CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
        BEFORE DELETE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'audit_events is append-only and cannot be deleted');
        END;
        """,
    ),
    (
        "0002_promptwars_extensions",
        "Add college institutions, college-level isolation, and offer status-change history for PromptWars 2026 requirements",
        """
        CREATE TABLE IF NOT EXISTS institutions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            code TEXT NOT NULL UNIQUE,
            city TEXT,
            allow_comp_analytics INTEGER NOT NULL DEFAULT 1,
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS institution_members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            institution_id INTEGER NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            member_role TEXT NOT NULL CHECK(member_role IN ('placement_coordinator','student')),
            student_roll_no TEXT,
            branch TEXT,
            graduation_year INTEGER,
            comp_visibility_consent INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            UNIQUE(institution_id, user_id)
        );
        CREATE INDEX IF NOT EXISTS idx_inst_members_inst ON institution_members(institution_id);
        CREATE INDEX IF NOT EXISTS idx_inst_members_user ON institution_members(user_id);

        CREATE TABLE IF NOT EXISTS offer_status_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            offer_id INTEGER NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
            status_type TEXT NOT NULL CHECK(status_type IN ('lifecycle','verification')),
            previous_status TEXT NOT NULL,
            new_status TEXT NOT NULL,
            updated_by INTEGER NOT NULL REFERENCES users(id),
            reason TEXT,
            evidence_ref TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_offer_status_hist_offer ON offer_status_history(offer_id);
        """,
    ),
    (
        "0003_security_hardening",
        "Add time-limited single-use password_reset_tokens table",
        """
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pw_reset_user ON password_reset_tokens(user_id);
        """,
    ),
    (
        "0004_performance_indexes",
        "Add secondary B-tree and partial indexes on hot query paths",
        """
        CREATE INDEX IF NOT EXISTS idx_offers_candidate ON offers(candidate_id) WHERE deleted_at IS NULL;
        CREATE INDEX IF NOT EXISTS idx_offers_org ON offers(organization_id) WHERE deleted_at IS NULL;
        CREATE INDEX IF NOT EXISTS idx_offers_status ON offers(overall_status) WHERE deleted_at IS NULL;
        CREATE INDEX IF NOT EXISTS idx_offers_code ON offers(offer_code);
        CREATE INDEX IF NOT EXISTS idx_documents_offer ON documents(offer_id);
        CREATE INDEX IF NOT EXISTS idx_documents_sha256 ON documents(sha256_hash);
        CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON user_sessions(token_hash);
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_notifications_user_read ON notifications(user_id, is_read);
        CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_events(created_at);
        """,
    ),
]


def run_migrations() -> list[str]:
    """Apply pending schema migrations idempotently and return newly applied version IDs."""
    applied_now: list[str] = []
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )
        existing = {
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        for version, desc, sql in MIGRATIONS:
            if version in existing:
                continue
            conn.executescript(sql)
            conn.execute(
                "INSERT INTO schema_migrations (version, description, applied_at) VALUES (?, ?, ?)",
                (version, desc, utc_now_iso()),
            )
            applied_now.append(version)
    return applied_now

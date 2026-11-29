"""Section 20 + PromptWars 2026: Clearly labelled synthetic demo data seeder including Placement Coordinators & Colleges."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from app.core.audit import log_audit_event
from app.core.config import GENERATED_DIR
from app.core.database import get_db
from app.core.security import encrypt_field, hash_password, utc_now_iso
from app.services.credentials_service import issue_verifiable_credential
from app.services.document_engine import analyze_offer_anomalies, extract_document_content, extract_structured_fields
from app.services.duplicate_engine import normalize_text, run_duplicate_and_conflict_analysis
from app.services.pdf_generator import generate_offer_pdf

DEMO_ACCOUNTS = [
    ("candidate@demo.offertrust.local", "OfferTrust!Cand2026", "Aarav Mehta (Demo Student/Candidate)", "candidate"),
    ("candidate2@demo.offertrust.local", "OfferTrust!Cand2026", "Priya Nair (Demo Student/Candidate)", "candidate"),
    ("hr@northstar-tech.example", "OfferTrust!HR2026", "Riya Kapoor (Demo HR - Northstar)", "hr"),
    ("hr@vertex-digital.example", "OfferTrust!HR2026", "Vikram Joshi (Demo HR - Vertex)", "hr"),
    ("admin@northstar-tech.example", "OfferTrust!Comp2026", "Siddharth Rao (Demo Admin - Northstar)", "company_admin"),
    ("coordinator@oist-demo.edu.example", "OfferTrust!Place2026", "Prof. Meera Deshmukh (Demo Placement Coordinator - OIST)", "placement_coordinator"),
    ("coordinator@apex-demo.edu.example", "OfferTrust!Place2026", "Prof. Rajesh Kulkarni (Demo Placement Coordinator - Apex)", "placement_coordinator"),
    ("investigator@demo.offertrust.local", "OfferTrust!Inv2026", "Ananya Verma (Demo Investigator)", "investigator"),
    ("superadmin@demo.offertrust.local", "OfferTrust!Super2026", "Karan Malhotra (Demo Super Admin)", "super_admin"),
]


def seed_demo_data() -> dict[str, Any]:
    """Seed synthetic demonstration accounts, companies, institutions, and offer scenarios idempotently."""
    with get_db() as conn:
        existing_offers = conn.execute("SELECT COUNT(*) FROM offers WHERE is_demo = 1").fetchone()[0]
        if existing_offers > 0:
            return {"status": "already_seeded"}

    now = utc_now_iso()
    user_ids: dict[str, int] = {}

    with get_db() as conn:
        for email, pw, name, role in DEMO_ACCOUNTS:
            existing_u = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if existing_u:
                uid = existing_u["id"]
                conn.execute(
                    "UPDATE users SET password_hash = ?, full_name = ?, role = ?, is_active = 1, is_demo = 1, deleted_at = NULL, updated_at = ? WHERE id = ?",
                    (hash_password(pw), name, role, now, uid),
                )
            else:
                cur = conn.execute(
                    "INSERT INTO users (email, password_hash, full_name, role, is_active, mfa_enabled, is_demo, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 0, 1, ?, ?)",
                    (email, hash_password(pw), name, role, now, now),
                )
                uid = cur.lastrowid
            user_ids[email] = uid
            conn.execute(
                """
                INSERT INTO user_profiles (user_id, location, headline, years_experience, current_designation, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET updated_at = excluded.updated_at
                """,
                (uid, "Bhopal, India", f"OfferTrust Demo {role.replace('_', ' ').title()}", 1.0, "Final Year B.Tech / Engineer", now),
            )

        # 2 Fictional Demo Colleges (proves strict college-level isolation)
        inst1 = conn.execute("SELECT id FROM institutions WHERE code = 'OIST-DEMO'").fetchone()
        inst1_id = inst1["id"] if inst1 else conn.execute(
            "INSERT INTO institutions (name, code, city, allow_comp_analytics, is_demo, created_at) VALUES ('Oriental Institute of Tech (Demo)', 'OIST-DEMO', 'Bhopal', 1, 1, ?)",
            (now,),
        ).lastrowid
        inst2 = conn.execute("SELECT id FROM institutions WHERE code = 'APEX-DEMO'").fetchone()
        inst2_id = inst2["id"] if inst2 else conn.execute(
            "INSERT INTO institutions (name, code, city, allow_comp_analytics, is_demo, created_at) VALUES ('Apex Engineering College (Demo)', 'APEX-DEMO', 'Pune', 1, 1, ?)",
            (now,),
        ).lastrowid

        # Map Coordinators & Students to their respective colleges
        conn.execute(
            "INSERT OR IGNORE INTO institution_members (institution_id, user_id, member_role, is_active, created_at) VALUES (?, ?, 'placement_coordinator', 1, ?)",
            (inst1_id, user_ids["coordinator@oist-demo.edu.example"], now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO institution_members (institution_id, user_id, member_role, is_active, created_at) VALUES (?, ?, 'placement_coordinator', 1, ?)",
            (inst2_id, user_ids["coordinator@apex-demo.edu.example"], now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO institution_members (institution_id, user_id, member_role, student_roll_no, branch, graduation_year, comp_visibility_consent, is_active, created_at) VALUES (?, ?, 'student', 'OIST2026CS001', 'CSE', 2026, 1, 1, ?)",
            (inst1_id, user_ids["candidate@demo.offertrust.local"], now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO institution_members (institution_id, user_id, member_role, student_roll_no, branch, graduation_year, comp_visibility_consent, is_active, created_at) VALUES (?, ?, 'student', 'OIST2026CS002', 'CSE', 2026, 0, 1, ?)",
            (inst1_id, user_ids["candidate2@demo.offertrust.local"], now),
        )

        # 3 Fictional Organizations
        orgs_spec = [
            ("Northstar Technologies", "Northstar Technologies Pvt. Ltd. (Demo)", "https://northstar-tech.example", "northstar-tech.example", "Enterprise cloud & AI systems (Synthetic Demo Company)", "CIN-DEMO-NS-2026", "identity_confirmed", 1, 1),
            ("Vertex Digital Systems", "Vertex Digital Systems Inc. (Demo)", "https://vertex-digital.example", "vertex-digital.example", "Fintech infrastructure & analytics (Synthetic Demo Company)", "CIN-DEMO-VX-2026", "domain_verified", 1, 0),
            ("BluePeak Innovations", "BluePeak Innovations LLP (Demo)", "https://bluepeak-innovations.example", "bluepeak-innovations.example", "Product design & engineering (Synthetic Demo Company)", "CIN-DEMO-BP-2026", "pending_review", 0, 0),
        ]
        org_ids: dict[str, int] = {}
        for name, legal, web, dom, desc, reg, vstat, dv, lr in orgs_spec:
            existing_org = conn.execute("SELECT id FROM organizations WHERE email_domain = ?", (dom,)).fetchone()
            if existing_org:
                oid = existing_org["id"]
            else:
                oid = conn.execute(
                    "INSERT INTO organizations (name, legal_entity_name, official_website, email_domain, business_description, registration_reference, verification_status, domain_verified, legal_reviewed, is_demo, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
                    (name, legal, web, dom, desc, reg, vstat, dv, lr, user_ids["admin@northstar-tech.example"], now, now),
                ).lastrowid
                conn.execute(
                    "INSERT INTO organization_domains (organization_id, domain, challenge_token, txt_record_host, txt_record_value, status, verified_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (oid, dom, f"offertrust-verify=demo-{oid}", f"_offertrust.{dom}", f"offertrust-verify=demo-{oid}", "verified" if dv else "pending", now if dv else None, now),
                )
            org_ids[name] = oid

        conn.execute("INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, permissions_json, is_authorized_signatory, is_active, created_at) VALUES (?, ?, 'company_admin', '{\"can_manage_members\":true,\"can_issue\":true,\"can_attest\":true}', 1, 1, ?)", (org_ids["Northstar Technologies"], user_ids["admin@northstar-tech.example"], now))
        conn.execute("INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, permissions_json, is_authorized_signatory, is_active, created_at) VALUES (?, ?, 'hr', '{\"can_issue\":true,\"can_attest\":true}', 1, 1, ?)", (org_ids["Northstar Technologies"], user_ids["hr@northstar-tech.example"], now))
        conn.execute("INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, permissions_json, is_authorized_signatory, is_active, created_at) VALUES (?, ?, 'hr', '{\"can_issue\":true,\"can_attest\":true}', 1, 1, ?)", (org_ids["Vertex Digital Systems"], user_ids["hr@vertex-digital.example"], now))

    cand1 = user_ids["candidate@demo.offertrust.local"]
    cand2 = user_ids["candidate2@demo.offertrust.local"]
    hr_ns = user_ids["hr@northstar-tech.example"]
    hr_vx = user_ids["hr@vertex-digital.example"]
    inv_u = user_ids["investigator@demo.offertrust.local"]
    sa_u = user_ids["superadmin@demo.offertrust.local"]

    def _create_demo_offer(
        *, code: str, cand_id: int, cand_name: str, cand_email: str, org_name: str, designation: str,
        ctc: str, base: str, var: str, bonus: str, issue_date: str, joining_date: str, exp_band: str,
        overall_status: str, lifecycle_status: str, source_type: str = "hr_issued",
        mint_cred: bool = False, revoke_cred: bool = False, create_pending_att: bool = False,
    ) -> tuple[int, int]:
        oid = org_ids[org_name]
        with get_db() as conn:
            offer_id = conn.execute(
                """
                INSERT INTO offers
                    (offer_code, candidate_id, candidate_name, candidate_email, organization_id, company_name,
                     designation, department, work_location, issue_date, joining_date,
                     annual_ctc_enc, base_salary_enc, variable_comp_enc, joining_bonus_enc,
                     benefits_text, signatory_name, signatory_designation, company_contact,
                     experience_band, source_type, overall_status, lifecycle_status, current_version,
                     is_demo, created_by, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'Engineering', 'Bengaluru, India', ?, ?, ?, ?, ?, ?, 'Health Insurance, Remote Stipend', 'Riya Kapoor', 'VP People Operations', 'hr@northstar-tech.example', ?, ?, ?, ?, 1, 1, ?, ?, ?)
                """,
                (
                    code, cand_id, cand_name, cand_email, oid, org_name, designation,
                    issue_date, joining_date, encrypt_field(ctc), encrypt_field(base),
                    encrypt_field(var), encrypt_field(bonus), exp_band, source_type,
                    overall_status, lifecycle_status, hr_ns if source_type == "hr_issued" else cand_id, now, now,
                ),
            ).lastrowid
            conn.execute(
                "INSERT INTO offer_versions (offer_id, version_number, snapshot_json, change_reason, changed_by, created_at) VALUES (?, 1, ?, 'Synthetic demo seed', ?, ?)",
                (offer_id, json.dumps({"offer_code": code, "annual_ctc": ctc, "designation": designation}), hr_ns, now),
            )
            conn.execute(
                "INSERT INTO offer_status_history (offer_id, status_type, previous_status, new_status, updated_by, reason, created_at) VALUES (?, 'lifecycle', 'draft', ?, ?, 'Initial demo lifecycle state', ?)",
                (offer_id, lifecycle_status, hr_ns, now),
            )

        pdf_path = GENERATED_DIR / f"demo_{code}.pdf"
        generate_offer_pdf(
            pdf_path, company_name=org_name, legal_entity_name=f"{org_name} Pvt. Ltd. (Demo)", offer_code=code,
            candidate_name=cand_name, candidate_email=cand_email, designation=designation, department="Engineering",
            work_location="Bengaluru, India", issue_date=issue_date, joining_date=joining_date,
            annual_ctc=ctc, base_salary=base, variable_comp=var, joining_bonus=bonus,
            benefits_text="Health Insurance, Remote Stipend", signatory_name="Riya Kapoor",
            signatory_designation="VP People Operations", company_contact="hr@northstar-tech.example", is_demo=True,
        )
        raw_bytes = pdf_path.read_bytes()
        sha = hashlib.sha256(raw_bytes).hexdigest()
        doc_info = extract_document_content(pdf_path, "application/pdf")
        fields = extract_structured_fields(doc_info["raw_text"])
        fields_map = {f["field_name"]: f["extracted_value"] for f in fields}

        with get_db() as conn:
            doc_id = conn.execute(
                "INSERT INTO documents (offer_id, uploaded_by, original_filename, stored_filename, storage_path, mime_type, file_size, sha256_hash, page_count, extraction_method, raw_text, normalized_text, metadata_json, malware_status, is_demo, created_at) VALUES (?, ?, ?, ?, ?, 'application/pdf', ?, ?, ?, ?, ?, ?, ?, 'clean', 1, ?)",
                (offer_id, cand_id, f"{code}.pdf", pdf_path.name, str(pdf_path), len(raw_bytes), sha, doc_info["page_count"], doc_info["extraction_method"], doc_info["raw_text"], normalize_text(doc_info["raw_text"]), json.dumps(doc_info["metadata"]), now),
            ).lastrowid
            for f in fields:
                conn.execute("INSERT INTO extracted_fields (document_id, offer_id, field_name, extracted_value, confirmed_value, confidence, extraction_source, is_user_corrected, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)", (doc_id, offer_id, f["field_name"], f["extracted_value"], f["extracted_value"], f["confidence"], f["extraction_source"], now))

        anom = analyze_offer_anomalies(fields_map, doc_info["metadata"], doc_info["has_crypto_sig"])
        dup = run_duplicate_and_conflict_analysis(document_id=doc_id, offer_id=offer_id, sha256_hash=sha, raw_text=doc_info["raw_text"], page_count=doc_info["page_count"], perceptual_hash=doc_info["perceptual_hash"], fields_map=fields_map)

        with get_db() as conn:
            conn.execute(
                "INSERT INTO verification_checks (offer_id, document_id, document_integrity_status, digital_signature_status, issuer_confirmation_status, duplicate_detection_status, field_confidence_avg, anomalies_json, duplicate_matches_json, summary_notes, checked_at) VALUES (?, ?, ?, ?, ?, ?, 0.91, ?, ?, 'Synthetic demo verification check.', ?)",
                (offer_id, doc_id, anom["document_integrity_status"], anom["digital_signature_status"], "confirmed" if mint_cred else "unconfirmed", dup["duplicate_detection_status"], json.dumps(anom["anomalies"]), json.dumps(dup["matches"]), now),
            )

        att_id = None
        if mint_cred or create_pending_att:
            with get_db() as conn:
                att_id = conn.execute(
                    "INSERT INTO issuer_attestations (offer_id, organization_id, requested_by, reviewed_by, status, confirmed_fields_json, remarks, requested_at, decided_at) VALUES (?, ?, ?, ?, ?, '{\"issuance\":true,\"compensation\":true}', ?, ?, ?)",
                    (offer_id, oid, cand_id, hr_ns if mint_cred else None, "confirmed" if mint_cred else "pending", "Confirmed by Northstar HR (Demo)" if mint_cred else None, now, now if mint_cred else None),
                ).lastrowid

        if mint_cred:
            cred = issue_verifiable_credential(offer_id=offer_id, organization_id=oid, attestation_id=att_id, actor_id=hr_ns)
            if revoke_cred:
                with get_db() as conn:
                    conn.execute("UPDATE credential_status SET status = 'revoked', revocation_reason = 'Offer superseded/withdrawn (Demo)', updated_by = ?, updated_at = ? WHERE credential_id = ?", (hr_ns, now, cred["id"]))
        return offer_id, doc_id

    offer1_id, _ = _create_demo_offer(
        code="NS-2026-1001", cand_id=cand1, cand_name="Aarav Mehta", cand_email="candidate@demo.offertrust.local",
        org_name="Northstar Technologies", designation="Senior Software Engineer",
        ctc="2400000", base="2000000", var="250000", bonus="150000",
        issue_date="2026-11-10", joining_date="2026-12-15", exp_band="Mid (3-5 yrs)",
        overall_status="verified", lifecycle_status="accepted", mint_cred=True,
    )
    _create_demo_offer(
        code="NS-2026-1002", cand_id=cand2, cand_name="Priya Nair", cand_email="candidate2@demo.offertrust.local",
        org_name="Northstar Technologies", designation="Senior Software Engineer",
        ctc="2600000", base="2150000", var="300000", bonus="150000",
        issue_date="2026-11-12", joining_date="2026-12-20", exp_band="Mid (3-5 yrs)",
        overall_status="verified", lifecycle_status="joined", mint_cred=True,
    )
    _create_demo_offer(
        code="VX-2026-2001", cand_id=cand1, cand_name="Aarav Mehta", cand_email="candidate@demo.offertrust.local",
        org_name="Vertex Digital Systems", designation="Senior Software Engineer",
        ctc="2750000", base="2300000", var="300000", bonus="150000",
        issue_date="2026-11-14", joining_date="2027-01-05", exp_band="Mid (3-5 yrs)",
        overall_status="verified", lifecycle_status="offered", mint_cred=True,
    )
    offer_alt_id, _ = _create_demo_offer(
        code="NS-2026-1001", cand_id=cand1, cand_name="Aarav Mehta", cand_email="candidate@demo.offertrust.local",
        org_name="Northstar Technologies", designation="Senior Software Engineer",
        ctc="3600000", base="3000000", var="400000", bonus="200000",
        issue_date="2026-11-10", joining_date="2026-12-15", exp_band="Mid (3-5 yrs)",
        overall_status="suspicious_review_required", lifecycle_status="offered", source_type="candidate_upload",
    )
    _create_demo_offer(
        code="NS-2026-1009", cand_id=cand1, cand_name="Aarav Mehta", cand_email="candidate@demo.offertrust.local",
        org_name="Northstar Technologies", designation="Staff Platform Engineer",
        ctc="3100000", base="2600000", var="350000", bonus="150000",
        issue_date="2026-11-22", joining_date="2027-01-15", exp_band="Senior (6-9 yrs)",
        overall_status="pending_issuer_verification", lifecycle_status="offered", source_type="candidate_upload",
        create_pending_att=True,
    )
    _create_demo_offer(
        code="NS-2026-0998", cand_id=cand1, cand_name="Aarav Mehta", cand_email="candidate@demo.offertrust.local",
        org_name="Northstar Technologies", designation="Backend Engineer",
        ctc="1900000", base="1600000", var="200000", bonus="100000",
        issue_date="2026-10-01", joining_date="2026-11-01", exp_band="Mid (3-5 yrs)",
        overall_status="revoked", lifecycle_status="withdrawn", mint_cred=True, revoke_cred=True,
    )

    with get_db() as conn:
        exp = (datetime.now(timezone.utc) + timedelta(days=7)).replace(microsecond=0).isoformat()
        gcur = conn.execute(
            "INSERT INTO consent_grants (offer_id, candidate_id, recipient_id, recipient_org_id, purpose, allowed_fields_json, access_mode, views_used, start_at, expires_at, status, created_at) VALUES (?, ?, ?, ?, 'Counter-offer compensation verification (Demo)', '[\"has_other_offer\",\"company_name\",\"designation\",\"base_salary\",\"annual_ctc\",\"lifecycle_status\"]', '7d', 0, ?, ?, 'active', ?)",
            (offer1_id, cand1, hr_vx, org_ids["Vertex Digital Systems"], now, exp, now),
        )
        conn.execute(
            "INSERT INTO sharing_sessions (consent_grant_id, share_token, watermark_text, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (gcur.lastrowid, f"demo-share-{uuid.uuid4().hex[:12]}", "CONFIDENTIAL — Shared with hr@vertex-digital.example via OfferTrust (Demo)", now, exp),
        )

        rcur = conn.execute(
            "INSERT INTO fraud_reports (report_uid, reporter_id, category, description, organization_name, organization_id, suspected_recruiter, suspected_domain, related_offer_id, is_confidential, status, is_demo, created_at, updated_at) VALUES ('FR-DEMO-9001', ?, 'company_impersonation', 'Synthetic Demo Report: Impersonating domain northstar-careers-pay.example sent fee-demanding fake offer letters claiming to be Northstar Technologies.', 'Northstar Technologies', ?, 'fake.hr@northstar-careers-pay.example', 'northstar-careers-pay.example', ?, 0, 'substantiated', 1, ?, ?)",
            (cand1, org_ids["Northstar Technologies"], offer_alt_id, now, now),
        )
        rep_id = rcur.lastrowid
        inv_id = conn.execute(
            "INSERT INTO investigations (report_id, assigned_investigator_id, priority, status, created_at, updated_at) VALUES (?, ?, 'high', 'substantiated', ?, ?)",
            (rep_id, inv_u, now, now),
        ).lastrowid
        conn.execute(
            "INSERT INTO investigation_decisions (investigation_id, decided_by, outcome, reasoning, evidence_refs_json, recommend_registry, created_at) VALUES (?, ?, 'substantiated', 'Confirmed domain impersonation against verified domain northstar-tech.example (Synthetic Demo Finding).', '[\"DEMO-DNS-MISMATCH\"]', 1, ?)",
            (inv_id, inv_u, now),
        )
        conn.execute(
            "INSERT INTO registry_entries (entry_uid, entity_type, entity_name, entity_identifier, investigation_id, visibility_status, summary, decision_authority_id, approved_by_super_admin_id, decision_timestamp, review_date, is_demo, created_at, updated_at) VALUES ('REG-DEMO-001', 'recruitment_domain', 'Northstar Careers Pay (Impersonator - Demo)', 'northstar-careers-pay.example', ?, 'published_warning', 'SYNTHETIC DEMO WARNING: Confirmed impersonating domain unaffiliated with verified organization Northstar Technologies (northstar-tech.example).', ?, ?, ?, ?, 1, ?, ?)",
            (inv_id, inv_u, sa_u, now, now, now, now),
        )
        conn.execute(
            "INSERT INTO compensation_requests (offer_id, candidate_id, requester_id, requester_org_id, requested_fields_json, purpose, status, created_at) VALUES (?, ?, ?, ?, '[\"has_other_offer\",\"company_name\",\"annual_ctc\",\"base_salary\"]', 'Final compensation parity review (Synthetic Demo Request)', 'pending', ?)",
            (offer1_id, cand1, hr_vx, org_ids["Vertex Digital Systems"], now),
        )
        conn.execute(
            "INSERT INTO notifications (user_id, title, message, category, link_path, is_read, created_at) VALUES (?, 'Offer Verified by Issuer (Demo)', 'Northstar Technologies confirmed Offer NS-2026-1001 and minted an Ed25519 credential.', 'verified', '/candidate/wallet', 0, ?)",
            (cand1, now),
        )
        conn.execute(
            "INSERT INTO notifications (user_id, title, message, category, link_path, is_read, created_at) VALUES (?, 'Compensation Consent Requested (Demo)', 'Vertex Digital Systems requested permission to verify competing offer details.', 'consent', '/candidate/compensation', 0, ?)",
            (cand1, now),
        )
        conn.execute(
            "INSERT INTO notifications (user_id, title, message, category, link_path, is_read, created_at) VALUES (?, 'Pending Verification Request (Demo)', 'Aarav Mehta requested issuer attestation for Offer NS-2026-1009.', 'verification', '/hr/dashboard', 0, ?)",
            (hr_ns, now),
        )

    log_audit_event(action="demo_environment_seeded", target_resource="system", result="success", context={"demo_users": len(DEMO_ACCOUNTS)})
    return {"status": "seeded", "demo_users": len(DEMO_ACCOUNTS)}


def reset_demo_data(*, confirm: bool = False) -> dict:
    """
    Safely reset ONLY synthetic demo records (is_demo = 1) and re-seed the demo environment.
    Non-demo user accounts, offers, and investigations (is_demo = 0) are preserved.
    """
    if not confirm:
        raise ValueError("Demo reset requires explicit confirmation (confirm=True / --yes).")

    with get_db() as conn:
        demo_user_ids = [r[0] for r in conn.execute("SELECT id FROM users WHERE is_demo = 1").fetchall()]
        demo_offer_ids = [r[0] for r in conn.execute("SELECT id FROM offers WHERE is_demo = 1").fetchall()]
        demo_org_ids = [r[0] for r in conn.execute("SELECT id FROM organizations WHERE is_demo = 1").fetchall()]
        demo_inst_ids = [r[0] for r in conn.execute("SELECT id FROM institutions WHERE is_demo = 1").fetchall()]
        demo_rep_ids = [r[0] for r in conn.execute("SELECT id FROM fraud_reports WHERE is_demo = 1").fetchall()]

        if demo_rep_ids:
            ph = ",".join("?" for _ in demo_rep_ids)
            inv_ids = [r[0] for r in conn.execute(f"SELECT id FROM investigations WHERE report_id IN ({ph})", demo_rep_ids).fetchall()]
            if inv_ids:
                iph = ",".join("?" for _ in inv_ids)
                conn.execute(f"DELETE FROM registry_entries WHERE investigation_id IN ({iph}) OR is_demo = 1", inv_ids)
                conn.execute(f"DELETE FROM appeals WHERE investigation_id IN ({iph})", inv_ids)
                conn.execute(f"DELETE FROM investigation_decisions WHERE investigation_id IN ({iph})", inv_ids)
                conn.execute(f"DELETE FROM investigation_notes WHERE investigation_id IN ({iph})", inv_ids)
                conn.execute(f"DELETE FROM investigations WHERE id IN ({iph})", inv_ids)
            conn.execute(f"DELETE FROM evidence_items WHERE report_id IN ({ph})", demo_rep_ids)
            conn.execute(f"DELETE FROM fraud_reports WHERE id IN ({ph})", demo_rep_ids)
        else:
            conn.execute("DELETE FROM registry_entries WHERE is_demo = 1")

        if demo_offer_ids:
            ph = ",".join("?" for _ in demo_offer_ids)
            grant_ids = [r[0] for r in conn.execute(f"SELECT id FROM consent_grants WHERE offer_id IN ({ph})", demo_offer_ids).fetchall()]
            if grant_ids:
                gph = ",".join("?" for _ in grant_ids)
                conn.execute(f"DELETE FROM access_events WHERE consent_grant_id IN ({gph})", grant_ids)
                conn.execute(f"DELETE FROM sharing_sessions WHERE consent_grant_id IN ({gph})", grant_ids)
                conn.execute(f"DELETE FROM consent_grants WHERE id IN ({gph})", grant_ids)
            conn.execute(f"DELETE FROM compensation_requests WHERE offer_id IN ({ph})", demo_offer_ids)
            cred_ids = [r[0] for r in conn.execute(f"SELECT id FROM credentials WHERE offer_id IN ({ph})", demo_offer_ids).fetchall()]
            if cred_ids:
                cph = ",".join("?" for _ in cred_ids)
                conn.execute(f"DELETE FROM credential_status WHERE credential_id IN ({cph})", cred_ids)
                conn.execute(f"DELETE FROM credentials WHERE id IN ({cph})", cred_ids)
            conn.execute(f"DELETE FROM issuer_attestations WHERE offer_id IN ({ph})", demo_offer_ids)
            conn.execute(f"DELETE FROM verification_checks WHERE offer_id IN ({ph})", demo_offer_ids)
            doc_ids = [r[0] for r in conn.execute(f"SELECT id FROM documents WHERE offer_id IN ({ph})", demo_offer_ids).fetchall()]
            if doc_ids:
                dph = ",".join("?" for _ in doc_ids)
                conn.execute(f"DELETE FROM document_fingerprints WHERE document_id IN ({dph})", doc_ids)
                conn.execute(f"DELETE FROM extracted_fields WHERE document_id IN ({dph})", doc_ids)
                conn.execute(f"DELETE FROM documents WHERE id IN ({dph})", doc_ids)
            conn.execute(f"DELETE FROM offer_status_history WHERE offer_id IN ({ph})", demo_offer_ids)
            conn.execute(f"DELETE FROM offer_versions WHERE offer_id IN ({ph})", demo_offer_ids)
            conn.execute(f"DELETE FROM offers WHERE id IN ({ph})", demo_offer_ids)

        if demo_org_ids:
            ph = ",".join("?" for _ in demo_org_ids)
            ref_orgs = {
                r[0]
                for r in conn.execute(
                    f"SELECT DISTINCT organization_id FROM offers WHERE organization_id IN ({ph}) "
                    f"UNION SELECT DISTINCT organization_id FROM fraud_reports WHERE organization_id IN ({ph}) "
                    f"UNION SELECT DISTINCT recipient_org_id FROM consent_grants WHERE recipient_org_id IN ({ph}) "
                    f"UNION SELECT DISTINCT organization_id FROM credentials WHERE organization_id IN ({ph})",
                    demo_org_ids * 4,
                ).fetchall()
                if r[0] is not None
            }
            del_orgs = [oid for oid in demo_org_ids if oid not in ref_orgs]
            if del_orgs:
                oph = ",".join("?" for _ in del_orgs)
                conn.execute(f"DELETE FROM organization_invitations WHERE organization_id IN ({oph})", del_orgs)
                conn.execute(f"DELETE FROM organization_members WHERE organization_id IN ({oph})", del_orgs)
                conn.execute(f"DELETE FROM organization_domains WHERE organization_id IN ({oph})", del_orgs)
                conn.execute(f"DELETE FROM organizations WHERE id IN ({oph})", del_orgs)

        if demo_inst_ids:
            ph = ",".join("?" for _ in demo_inst_ids)
            conn.execute(f"DELETE FROM institution_members WHERE institution_id IN ({ph})", demo_inst_ids)
            conn.execute(f"DELETE FROM institutions WHERE id IN ({ph})", demo_inst_ids)

        if demo_user_ids:
            ph = ",".join("?" for _ in demo_user_ids)
            conn.execute(f"DELETE FROM notifications WHERE user_id IN ({ph})", demo_user_ids)
            conn.execute(f"DELETE FROM password_reset_tokens WHERE user_id IN ({ph})", demo_user_ids)
            conn.execute(f"DELETE FROM user_sessions WHERE user_id IN ({ph})", demo_user_ids)
            conn.execute(f"DELETE FROM user_profiles WHERE user_id IN ({ph})", demo_user_ids)
            # Delete demo user rows only if no non-demo or append-only FK references them
            for uid in demo_user_ids:
                conn.execute("SAVEPOINT sp_del_demo_user")
                try:
                    conn.execute("DELETE FROM users WHERE id = ?", (uid,))
                    conn.execute("RELEASE SAVEPOINT sp_del_demo_user")
                except (sqlite3.IntegrityError, sqlite3.OperationalError):
                    conn.execute("ROLLBACK TO SAVEPOINT sp_del_demo_user")
                    conn.execute("RELEASE SAVEPOINT sp_del_demo_user")

    log_audit_event(action="demo_environment_reset", target_resource="system", result="success")
    return seed_demo_data()

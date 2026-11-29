"""
OfferTrust — Mandatory 18-Test Acceptance & Security Verification Suite (Section 22).
Executes every workflow end-to-end against real FastAPI endpoints, SQLite relational DB,
ReportLab PDF generation, pdfplumber/OCR extraction, 6-layer duplicate engine, and Ed25519 signing.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

from app.core.database import get_db, set_db_path
from app.core.migrations import run_migrations
from app.main import app
from app.services.pdf_generator import generate_offer_pdf
from app.services.seed_demo import seed_demo_data


class OfferTrustAcceptanceSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="offertrust_test_")
        cls.test_db = Path(cls.tmpdir.name) / "test_offertrust.db"
        set_db_path(cls.test_db)
        run_migrations()
        seed_demo_data()
        cls.pdf_dir = Path(cls.tmpdir.name) / "pdfs"
        cls.pdf_dir.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmpdir.cleanup()

    def _login(self, email: str, password: str) -> TestClient:
        c = TestClient(app)
        r = c.post("/api/v1/auth/login", json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, f"Login failed for {email}: {r.text}")
        return c

    def _make_pdf(self, name: str, **overrides) -> Path:
        defaults = dict(
            company_name="Northstar Technologies",
            legal_entity_name="Northstar Technologies Pvt. Ltd. (Demo)",
            offer_code="NS-TEST-5001",
            candidate_name="Aarav Mehta",
            candidate_email="candidate@demo.offertrust.local",
            designation="Senior Backend Engineer",
            department="Platform Engineering",
            work_location="Bengaluru, India",
            issue_date="2026-11-20",
            joining_date="2027-01-10",
            annual_ctc="2500000",
            base_salary="2100000",
            variable_comp="250000",
            joining_bonus="150000",
            benefits_text="Health Insurance, Learning Budget",
            signatory_name="Riya Kapoor",
            signatory_designation="VP People Operations",
            company_contact="hr@northstar-tech.example",
            is_demo=True,
        )
        defaults.update(overrides)
        p = self.pdf_dir / name
        return generate_offer_pdf(p, **defaults)

    # TEST 1: Candidate uploads a genuine synthetic offer -> processed & fields extracted, NOT auto-verified
    def test_01_candidate_upload_and_extraction(self):
        cand = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        pdf = self._make_pdf("test01_genuine.pdf", offer_code="NS-TEST-1001")
        with pdf.open("rb") as f:
            r = cand.post("/api/v1/offers/upload", files={"file": ("test01_genuine.pdf", f, "application/pdf")})
        self.assertEqual(r.status_code, 201, r.text)
        data = r.json()
        self.assertEqual(data["offer_code"], "NS-TEST-1001")
        self.assertNotEqual(data["overall_status"], "verified", "OCR alone must NEVER mark offer verified")
        extracted = {x["field_name"]: x["extracted_value"] for x in data["extracted_fields"]}
        self.assertEqual(extracted["company_name"], "Northstar Technologies")
        self.assertEqual(extracted["annual_ctc"], "2500000")

    # TEST 2: Candidate uploads the same document twice -> exact duplicate identified
    def test_02_exact_duplicate_detection(self):
        cand = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        pdf = self._make_pdf("test02_dup.pdf", offer_code="NS-TEST-2002")
        with pdf.open("rb") as f:
            r1 = cand.post("/api/v1/offers/upload", files={"file": ("test02_dup.pdf", f, "application/pdf")})
        self.assertEqual(r1.status_code, 201)
        with pdf.open("rb") as f:
            r2 = cand.post("/api/v1/offers/upload", files={"file": ("test02_dup.pdf", f, "application/pdf")})
        self.assertEqual(r2.status_code, 201)
        self.assertEqual(r2.json()["duplicate_detection_status"], "exact_duplicate")

    # TEST 3: Candidate changes salary in previously uploaded document -> suspected modification detected
    def test_03_altered_salary_modification_detection(self):
        cand = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        pdf1 = self._make_pdf("test03_orig.pdf", offer_code="NS-TEST-3003", annual_ctc="2200000", base_salary="1800000")
        pdf2 = self._make_pdf("test03_mod.pdf", offer_code="NS-TEST-3003", annual_ctc="3400000", base_salary="2900000")
        with pdf1.open("rb") as f:
            self.assertEqual(cand.post("/api/v1/offers/upload", files={"file": ("orig.pdf", f, "application/pdf")}).status_code, 201)
        with pdf2.open("rb") as f:
            r2 = cand.post("/api/v1/offers/upload", files={"file": ("mod.pdf", f, "application/pdf")})
        self.assertEqual(r2.status_code, 201)
        d2 = r2.json()
        self.assertEqual(d2["duplicate_detection_status"], "suspected_modification")
        self.assertEqual(d2["overall_status"], "suspicious_review_required")

    # TEST 4: Two legitimate offers use same company template -> same_template, NOT flagged as fraud
    def test_04_same_template_not_flagged_fraud(self):
        cand1 = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        cand2 = self._login("candidate2@demo.offertrust.local", "OfferTrust!Cand2026")
        p1 = self._make_pdf("test04_a.pdf", offer_code="NS-TPL-4001", candidate_name="Aarav Mehta")
        p2 = self._make_pdf("test04_b.pdf", offer_code="NS-TPL-4002", candidate_name="Priya Nair", candidate_email="candidate2@demo.offertrust.local")
        with p1.open("rb") as f:
            self.assertEqual(cand1.post("/api/v1/offers/upload", files={"file": ("a.pdf", f, "application/pdf")}).status_code, 201)
        with p2.open("rb") as f:
            r2 = cand2.post("/api/v1/offers/upload", files={"file": ("b.pdf", f, "application/pdf")})
        self.assertEqual(r2.status_code, 201)
        d2 = r2.json()
        self.assertEqual(d2["duplicate_detection_status"], "same_template")
        self.assertNotEqual(d2["overall_status"], "suspicious_review_required")

    # TEST 5 & TEST 6 & TEST 16: HR confirms offer -> Ed25519 signed credential minted -> QR verify passes -> Tampering fails signature
    def test_05_06_16_hr_attestation_credential_qr_and_tamper_detection(self):
        cand = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        hr = self._login("hr@northstar-tech.example", "OfferTrust!HR2026")

        p = self._make_pdf("test05_verify.pdf", offer_code="NS-TEST-5005")
        with p.open("rb") as f:
            up = cand.post("/api/v1/offers/upload", files={"file": ("v.pdf", f, "application/pdf")}).json()
        req = cand.post(f"/api/v1/offers/{up['offer_id']}/verify", json={})
        self.assertEqual(req.status_code, 201)
        att_id = req.json()["attestation_id"]

        conf = hr.post(f"/api/v1/issuer/attestations/{att_id}/confirm", json={"confirmed_fields": {"issuance": True}, "remarks": "Verified"})
        self.assertEqual(conf.status_code, 200)
        cred_uid = conf.json()["credential"]["credential_uid"]

        # TEST 16: Public QR endpoint verifies signature and excludes salary
        pub = TestClient(app).get(f"/api/v1/credentials/{cred_uid}/verify")
        self.assertEqual(pub.status_code, 200)
        pdata = pub.json()
        self.assertTrue(pdata["signature_valid"])
        self.assertEqual(pdata["current_status"], "active")
        self.assertNotIn("annual_ctc", pdata)

        # TEST 6: Tamper with stored credential payload -> signature validation MUST fail
        with get_db() as conn:
            row = conn.execute("SELECT payload_json FROM credentials WHERE credential_uid = ?", (cred_uid,)).fetchone()
            tampered = row["payload_json"].replace("NS-TEST-5005", "NS-FAKE-9999")
            conn.execute("UPDATE credentials SET payload_json = ? WHERE credential_uid = ?", (tampered, cred_uid))

        pub_tampered = TestClient(app).get(f"/api/v1/credentials/{cred_uid}/verify").json()
        self.assertFalse(pub_tampered["signature_valid"])
        self.assertEqual(pub_tampered["current_status"], "tampered_invalid_signature")

    # TEST 7, TEST 8, TEST 18: Granular field-level sharing, revocation, and unauthorized access denial
    def test_07_08_18_compensation_field_level_consent_revocation_and_isolation(self):
        cand = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        hr_vx = self._login("hr@vertex-digital.example", "OfferTrust!HR2026")
        other_cand = self._login("candidate2@demo.offertrust.local", "OfferTrust!Cand2026")

        offers = cand.get("/api/v1/offers").json()["items"]
        target_offer_id = offers[0]["id"]

        # TEST 7: Candidate shares ONLY base_salary and annual_ctc
        grant = cand.post("/api/v1/compensation/consents", json={
            "offer_id": target_offer_id,
            "recipient_email": "hr@vertex-digital.example",
            "purpose": "Offer benchmark check",
            "allowed_fields": ["base_salary", "annual_ctc"],
            "access_mode": "24h",
        })
        self.assertEqual(grant.status_code, 201)
        gid = grant.json()["id"]

        # Recruiter accesses grant -> gets ONLY base_salary & annual_ctc
        view = hr_vx.get(f"/api/v1/compensation/consents/{gid}")
        self.assertEqual(view.status_code, 200)
        disclosed = view.json()["disclosed_data"]
        self.assertEqual(set(disclosed.keys()), {"base_salary", "annual_ctc"})
        self.assertNotIn("joining_bonus", disclosed)
        self.assertNotIn("variable_comp", disclosed)

        # TEST 18: Another user tries to access candidate's compensation -> 403 Forbidden
        unauth = other_cand.get(f"/api/v1/compensation/consents/{gid}")
        self.assertEqual(unauth.status_code, 403)

        # TEST 8: Candidate revokes access -> future recruiter access is denied
        rev = cand.post(f"/api/v1/compensation/consents/{gid}/revoke")
        self.assertEqual(rev.status_code, 200)
        after_rev = hr_vx.get(f"/api/v1/compensation/consents/{gid}")
        self.assertEqual(after_rev.status_code, 403)

    # TEST 9: Recruiter from Company A (Vertex) tries to access Company B (Northstar) private records -> 403 Denied
    def test_09_cross_company_isolation(self):
        hr_vx = self._login("hr@vertex-digital.example", "OfferTrust!HR2026")
        # Northstar org_id = 1, Vertex org_id = 2
        r_members = hr_vx.get("/api/v1/organizations/1/members")
        self.assertEqual(r_members.status_code, 403)

        # Find a Northstar offer and verify Vertex HR cannot read it
        hr_ns = self._login("hr@northstar-tech.example", "OfferTrust!HR2026")
        ns_offers = hr_ns.get("/api/v1/offers").json()["items"]
        self.assertTrue(len(ns_offers) > 0)
        r_offer = hr_vx.get(f"/api/v1/offers/{ns_offers[0]['id']}")
        self.assertEqual(r_offer.status_code, 403)

    # TEST 10, TEST 11, TEST 12, TEST 13: Fraud report -> no auto public blacklist -> Investigator decision -> Appeal
    def test_10_11_12_13_fraud_investigation_registry_and_appeal(self):
        cand = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        inv = self._login("investigator@demo.offertrust.local", "OfferTrust!Inv2026")

        before_pub = len(TestClient(app).get("/api/v1/registry").json()["items"])

        # TEST 10: Submit fraud report -> creates investigation
        rep = cand.post("/api/v1/fraud/reports", json={
            "category": "recruitment_fee_scam",
            "organization_name": "FakeRecruit Co",
            "suspected_domain": "fakerecruit-fee-scam.example",
            "description": "Demanded upfront security deposit via unofficial domain.",
        })
        self.assertEqual(rep.status_code, 201)
        inv_id = rep.json()["investigation_id"]
        self.assertFalse(rep.json()["registry_published"])

        # TEST 11: Unverified report MUST NOT appear in public registry
        after_pub = len(TestClient(app).get("/api/v1/registry").json()["items"])
        self.assertEqual(before_pub, after_pub)

        # TEST 12: Investigator records substantiated finding with reasoning & evidence refs
        dec = inv.post(f"/api/v1/fraud/investigations/{inv_id}/decisions", json={
            "outcome": "substantiated",
            "reasoning": "Verified domain mismatch and payment demand evidence.",
            "evidence_refs": ["EV-TEST-01"],
            "recommend_registry": True,
        })
        self.assertEqual(dec.status_code, 201)
        self.assertEqual(dec.json()["outcome"], "substantiated")

        # TEST 13: Affected party submits appeal -> appeal created & case status changes to appealed
        ap = cand.post("/api/v1/fraud/appeals", json={
            "investigation_id": inv_id,
            "reason": "Requesting secondary review of domain ownership evidence.",
        })
        self.assertEqual(ap.status_code, 201)
        self.assertEqual(ap.json()["case_status"], "appealed")

    # TEST 14: Unauthorized user attempts administrative action -> 403 + security event recorded
    def test_14_unauthorized_admin_action_logged(self):
        cand = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        sa = self._login("superadmin@demo.offertrust.local", "OfferTrust!Super2026")

        before_sec = len(sa.get("/api/v1/security/events").json()["items"])
        r = cand.get("/api/v1/security/users")
        self.assertEqual(r.status_code, 403)
        after_sec = len(sa.get("/api/v1/security/events").json()["items"])
        self.assertGreater(after_sec, before_sec)

    # TEST 15: Malicious or invalid upload is rejected / quarantined
    def test_15_malicious_upload_rejected_and_quarantined(self):
        cand = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        # Fake PDF containing active /JavaScript payload
        bad_pdf = b"%PDF-1.4\n1 0 obj << /JavaScript (app.alert('xss')) >> endobj\n%%EOF"
        r1 = cand.post("/api/v1/offers/upload", files={"file": ("evil.pdf", bad_pdf, "application/pdf")})
        self.assertEqual(r1.status_code, 400)
        self.assertIn("quarantined", r1.json()["detail"].lower())

        # Executable disguised as .pdf
        bad_exe = b"MZ\x90\x00This is an exe disguised as pdf"
        r2 = cand.post("/api/v1/offers/upload", files={"file": ("malware.pdf", bad_exe, "application/pdf")})
        self.assertEqual(r2.status_code, 400)

    # TEST 17: Expired credential is reported as expired, NOT active
    def test_17_expired_credential_reported_expired(self):
        hr = self._login("hr@northstar-tech.example", "OfferTrust!HR2026")
        issued = hr.post("/api/v1/offers/issue", json={
            "organization_id": 1,
            "candidate_name": "Aarav Mehta",
            "candidate_email": "candidate@demo.offertrust.local",
            "designation": "Staff Engineer",
            "issue_date": "2026-11-01",
            "joining_date": "2026-12-01",
            "annual_ctc": "3000000",
            "base_salary": "2500000",
        })
        self.assertEqual(issued.status_code, 201)
        cred_uid = issued.json()["credential"]["credential_uid"]

        past_iso = (datetime.now(timezone.utc) - timedelta(days=2)).replace(microsecond=0).isoformat()
        with get_db() as conn:
            conn.execute("UPDATE credentials SET expires_at = ? WHERE credential_uid = ?", (past_iso, cred_uid))

        pub = TestClient(app).get(f"/api/v1/credentials/{cred_uid}/verify").json()
        self.assertEqual(pub["current_status"], "expired")
        self.assertFalse(pub["issuance_confirmed"])

    # BONUS SECURITY TEST: Verify audit_events table is strictly append-only (SQLite trigger blocks UPDATE/DELETE)
    def test_19_audit_events_append_only_protection(self):
        with self.assertRaises(sqlite3.IntegrityError):
            with get_db() as conn:
                conn.execute("DELETE FROM audit_events WHERE id = 1")


if __name__ == "__main__":
    unittest.main(verbosity=2)

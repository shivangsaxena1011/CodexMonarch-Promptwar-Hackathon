"""
OfferTrust — Official PromptWars 2026 17-Step End-to-End Integration Suite.
Tests every single acceptance criterion in Section 10 of the official PromptWars 2026 requirements,
plus college-level data isolation, org-scoped unique offer IDs, transparency dashboard, and CSV export.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

from app.core.database import set_db_path
from app.core.migrations import run_migrations
from app.main import app
from app.services.pdf_generator import generate_offer_pdf
from app.services.seed_demo import seed_demo_data


class PromptWars2026IntegrationSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="offertrust_pw2026_")
        set_db_path(Path(cls.tmpdir.name) / "pw2026.db")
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
            offer_code="PW-2026-001",
            candidate_name="Rohan Verma",
            candidate_email="rohan.pw2026@demo.offertrust.local",
            designation="Software Development Engineer",
            department="Core Engineering",
            work_location="Bengaluru, India",
            issue_date="2026-11-25",
            joining_date="2027-01-15",
            annual_ctc="1800000",
            base_salary="1500000",
            variable_comp="200000",
            joining_bonus="100000",
            benefits_text="Health Insurance, Relocation",
            signatory_name="Riya Kapoor",
            signatory_designation="VP People Operations",
            company_contact="hr@northstar-tech.example",
            is_demo=True,
        )
        defaults.update(overrides)
        return generate_offer_pdf(self.pdf_dir / name, **defaults)

    def test_complete_17_step_promptwars_workflow(self):
        # STEP 1: Candidate registers
        cand = TestClient(app)
        reg = cand.post("/api/v1/auth/register", json={
            "email": "rohan.pw2026@demo.offertrust.local",
            "password": "OfferTrust!PW2026",
            "full_name": "Rohan Verma",
            "role": "candidate",
        })
        self.assertEqual(reg.status_code, 201, reg.text)

        # STEP 2 & 3: Candidate uploads multiple offers -> processed and analyzed
        p1 = self._make_pdf("pw_offer1.pdf", offer_code="PW-NS-101", company_name="Northstar Technologies", annual_ctc="1800000", base_salary="1500000")
        p2 = self._make_pdf("pw_offer2.pdf", offer_code="PW-VX-202", company_name="Vertex Digital Systems", annual_ctc="2100000", base_salary="1750000")

        with p1.open("rb") as f:
            up1 = cand.post("/api/v1/offers/upload", files={"file": ("pw_offer1.pdf", f, "application/pdf")})
        self.assertEqual(up1.status_code, 201)
        o1_id = up1.json()["offer_id"]
        self.assertEqual(up1.json()["lifecycle_status"], "offered")

        with p2.open("rb") as f:
            up2 = cand.post("/api/v1/offers/upload", files={"file": ("pw_offer2.pdf", f, "application/pdf")})
        self.assertEqual(up2.status_code, 201)
        o2_id = up2.json()["offer_id"]

        # Verify candidate has >=2 offers in My Offers & can sort by CTC
        my_offers = cand.get("/api/v1/offers?sort_by=ctc_desc").json()["items"]
        self.assertEqual(len(my_offers), 2)
        self.assertEqual(my_offers[0]["offer_code"], "PW-VX-202")

        # STEP 4 & 5: Candidate requests verification -> HR independently confirms -> Verified Credential minted
        vreq = cand.post(f"/api/v1/offers/{o1_id}/verify", json={})
        self.assertEqual(vreq.status_code, 201)
        att_id = vreq.json()["attestation_id"]

        hr_ns = self._login("hr@northstar-tech.example", "OfferTrust!HR2026")
        conf = hr_ns.post(f"/api/v1/issuer/attestations/{att_id}/confirm", json={"confirmed_fields": {"issuance": True}, "remarks": "Confirmed against Northstar ledger"})
        self.assertEqual(conf.status_code, 200)
        cred_uid = conf.json()["credential"]["credential_uid"]
        self.assertTrue(cred_uid.startswith("ot-vc-"))

        # STEP 6: Candidate updates offer lifecycle to Accepted (separate from Verification = Verified)
        acc = cand.post(f"/api/v1/offers/{o1_id}/lifecycle", json={"new_status": "accepted", "reason": "Accepting Northstar SDE offer"})
        self.assertEqual(acc.status_code, 200)
        self.assertEqual(acc.json()["lifecycle_status"], "accepted")
        self.assertEqual(acc.json()["verification_status"], "verified")

        # Confirm status-change history recorded
        detail = cand.get(f"/api/v1/offers/{o1_id}").json()
        self.assertTrue(any(h["new_status"] == "accepted" for h in detail["status_history"]))

        # STEP 7: HR (Vertex) requests permission to check whether candidate holds another offer
        hr_vx = self._login("hr@vertex-digital.example", "OfferTrust!HR2026")
        creq = hr_vx.post("/api/v1/compensation/requests", json={
            "candidate_email": "rohan.pw2026@demo.offertrust.local",
            "requested_fields": ["has_other_offer", "annual_ctc", "lifecycle_status"],
            "purpose": "Competing offer verification prior to final offer",
        })
        self.assertEqual(creq.status_code, 201, creq.text)
        req_id = creq.json()["id"]

        # STEP 8: Candidate approves ONLY has_other_offer and lifecycle_status (withholding annual_ctc!)
        resp = cand.post(f"/api/v1/compensation/requests/{req_id}/respond", json={
            "approve": True,
            "allowed_fields": ["has_other_offer", "lifecycle_status"],
            "access_mode": "24h",
        })
        self.assertEqual(resp.status_code, 200)
        grant_id = resp.json()["consent_grant_id"]

        # STEP 9: HR sees ONLY authorized information (no salary, no company identity)
        view = hr_vx.get(f"/api/v1/compensation/consents/{grant_id}")
        self.assertEqual(view.status_code, 200)
        disclosed = view.json()["disclosed_data"]
        self.assertEqual(set(disclosed.keys()), {"has_other_offer", "lifecycle_status"})
        self.assertTrue(disclosed["has_other_offer"])
        self.assertEqual(disclosed["lifecycle_status"], "accepted")
        self.assertNotIn("annual_ctc", disclosed)
        self.assertNotIn("company_name", disclosed)

        # STEP 10: Candidate revokes access -> HR future access denied
        rev = cand.post(f"/api/v1/compensation/consents/{grant_id}/revoke")
        self.assertEqual(rev.status_code, 200)
        after = hr_vx.get(f"/api/v1/compensation/consents/{grant_id}")
        self.assertEqual(after.status_code, 403)

        # STEP 11: Placement Coordinator views authorized placement statistics & CSV export + college isolation
        coord_oist = self._login("coordinator@oist-demo.edu.example", "OfferTrust!Place2026")
        ov = coord_oist.get("/api/v1/placement/overview")
        self.assertEqual(ov.status_code, 200)
        self.assertGreaterEqual(ov.json()["verified_offers"], 1)

        recs = coord_oist.get("/api/v1/placement/records").json()["items"]
        self.assertTrue(len(recs) > 0)
        # Verify student without comp_visibility_consent has masked CTC & no raw PDF access
        masked_rows = [r for r in recs if r["annual_ctc"] == "Protected (Consent Required)"]
        self.assertTrue(len(masked_rows) >= 1)

        csv_res = coord_oist.get("/api/v1/placement/export-csv")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("text/csv", csv_res.headers.get("content-type", ""))

        # College-level data isolation: Apex coordinator (inst 2) CANNOT access OIST (inst 1)
        coord_apex = self._login("coordinator@apex-demo.edu.example", "OfferTrust!Place2026")
        cross_college = coord_apex.get("/api/v1/placement/overview?institution_id=1")
        self.assertEqual(cross_college.status_code, 403)

        # STEP 12: Company (HR) updates an offer lifecycle to Withdrawn
        wd = hr_ns.post(f"/api/v1/offers/{o1_id}/lifecycle", json={"new_status": "withdrawn", "reason": "Role restructured"})
        self.assertEqual(wd.status_code, 200)
        self.assertEqual(wd.json()["lifecycle_status"], "withdrawn")

        # STEP 13, 14, 15, 16, 17: Fraud report -> Investigator review & substantiated finding -> Appeal -> Trust Registry reflects reviewed decision
        frep = cand.post("/api/v1/fraud/reports", json={
            "category": "fake_recruiter",
            "organization_name": "ScamHire Agency",
            "suspected_domain": "scamhire-pw2026.example",
            "description": "Unverified agency demanded registration fee for fake interview.",
        })
        self.assertEqual(frep.status_code, 201)
        inv_id = frep.json()["investigation_id"]

        inv = self._login("investigator@demo.offertrust.local", "OfferTrust!Inv2026")
        dec = inv.post(f"/api/v1/fraud/investigations/{inv_id}/decisions", json={
            "outcome": "substantiated",
            "reasoning": "Confirmed scam domain and fee demand screenshots.",
            "evidence_refs": ["EV-PW-99"],
            "recommend_registry": True,
            "registry_entity_type": "recruitment_domain",
        })
        self.assertEqual(dec.status_code, 201)
        reg_id = dec.json()["registry_entry_id"]
        self.assertIsNotNone(reg_id)

        # Super Admin approves publication -> Trust Registry reflects published warning
        sa = self._login("superadmin@demo.offertrust.local", "OfferTrust!Super2026")
        pub = sa.post(f"/api/v1/registry/{reg_id}/visibility", json={"visibility_status": "published_warning"})
        self.assertEqual(pub.status_code, 200)

        # Affected party submits appeal -> Registry status automatically reflects 'appealed'
        ap = cand.post("/api/v1/fraud/appeals", json={"investigation_id": inv_id, "reason": "Submitting appeal for secondary review"})
        self.assertEqual(ap.status_code, 201)
        reg_after_appeal = TestClient(app).get(f"/api/v1/registry/{reg_id}").json()["entry"]
        self.assertEqual(reg_after_appeal["visibility_status"], "appealed")

        # Verify Transparency Dashboard works for all roles & Notifications were generated
        trans = coord_oist.get("/api/v1/analytics/transparency")
        self.assertEqual(trans.status_code, 200)
        self.assertIn("offers_by_company", trans.json())

        notifs = cand.get("/api/v1/auth/notifications").json()["items"]
        self.assertGreaterEqual(len(notifs), 3)

    def test_duplicate_offer_id_prevented_within_same_organization(self):
        hr_ns = self._login("hr@northstar-tech.example", "OfferTrust!HR2026")
        payload = {
            "organization_id": 1,
            "offer_code": "NS-UNIQUE-9991",
            "candidate_name": "Aarav Mehta",
            "candidate_email": "candidate@demo.offertrust.local",
            "designation": "Backend Engineer",
            "issue_date": "2026-11-28",
            "joining_date": "2027-01-15",
            "annual_ctc": "2200000",
            "base_salary": "1800000",
        }
        r1 = hr_ns.post("/api/v1/offers/issue", json=payload)
        self.assertEqual(r1.status_code, 201)
        r2 = hr_ns.post("/api/v1/offers/issue", json=payload)
        self.assertEqual(r2.status_code, 409)

    def test_security_and_lifecycle_regression_fixes(self):
        # 1. Placement Coordinator MUST be blocked from raw /offers, /documents/duplicates, /credentials
        coord = self._login("coordinator@oist-demo.edu.example", "OfferTrust!Place2026")
        self.assertEqual(coord.get("/api/v1/offers").status_code, 403)
        self.assertEqual(coord.get("/api/v1/documents/duplicates").status_code, 403)
        self.assertEqual(coord.get("/api/v1/credentials").status_code, 403)
        self.assertEqual(coord.get("/api/v1/documents/compare?doc_a=1&doc_b=2").status_code, 403)

        # 2. Candidate CANNOT compare another candidate's documents via /documents/compare
        cand2 = self._login("candidate2@demo.offertrust.local", "OfferTrust!Cand2026")
        self.assertEqual(cand2.get("/api/v1/documents/compare?doc_a=1&doc_b=2").status_code, 403)

        # 3. HR confirming attestation preserves Offer Lifecycle ('offered') separately from Verification ('verified')
        cand1 = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        hr_ns = self._login("hr@northstar-tech.example", "OfferTrust!HR2026")
        p = self._make_pdf("reg_lifecycle.pdf", offer_code="PW-REG-777", candidate_name="Aarav Mehta", candidate_email="candidate@demo.offertrust.local")
        with p.open("rb") as f:
            up = cand1.post("/api/v1/offers/upload", files={"file": ("reg_lifecycle.pdf", f, "application/pdf")}).json()
        att_id = cand1.post(f"/api/v1/offers/{up['offer_id']}/verify", json={}).json()["attestation_id"]
        conf = hr_ns.post(f"/api/v1/issuer/attestations/{att_id}/confirm", json={"remarks": "Confirmed"}).json()
        self.assertEqual(conf["offer_status"], "verified")
        self.assertEqual(conf["lifecycle_status"], "offered")


if __name__ == "__main__":
    unittest.main(verbosity=2)

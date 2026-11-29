"""End-to-end tests for audit-identified gaps and newly implemented workflows."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

_tmp_dir = tempfile.TemporaryDirectory()
os.environ["OFFERTRUST_STORAGE_DIR"] = str(Path(_tmp_dir.name) / "storage")
os.environ["OFFERTRUST_DB_PATH"] = str(Path(_tmp_dir.name) / "test_audit_gaps.db")
os.environ["OFFERTRUST_AUTO_SEED"] = "0"

from fastapi.testclient import TestClient

from app.core.migrations import run_migrations
from app.main import app
from app.services.pdf_generator import generate_offer_pdf
from app.services.seed_demo import seed_demo_data


class OfferTrustAuditGapsSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        run_migrations()
        seed_demo_data()
        cls.client = TestClient(app)

    def _login(self, email: str, password: str) -> str:
        self.client.cookies.clear()
        res = self.client.post("/api/v1/auth/login", json={"email": email, "password": password})
        self.assertEqual(res.status_code, 200, res.text)
        self.client.cookies.clear()
        return res.json()["token"]

    def _auth_headers(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def test_01_company_record_comparison_and_verification_explanation(self) -> None:
        hr_tok = self._login("hr@northstar-tech.example", "OfferTrust!HR2026")
        cand_tok = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")

        # HR issues an official offer with unique code
        issue_res = self.client.post(
            "/api/v1/offers/issue",
            headers=self._auth_headers(hr_tok),
            json={
                "organization_id": 1,
                "candidate_name": "Aarav Mehta",
                "candidate_email": "candidate@demo.offertrust.local",
                "designation": "Staff Engineer",
                "issue_date": "2026-11-29",
                "joining_date": "2027-02-01",
                "annual_ctc": "3000000",
                "base_salary": "2400000",
                "variable_comp": "400000",
                "joining_bonus": "200000",
                "offer_code": "NS-2026-COMP-777",
            },
        )
        self.assertEqual(issue_res.status_code, 201, issue_res.text)

        # Candidate uploads a PDF with the same offer code but altered CTC (3900000 vs 3000000)
        pdf_path = Path(_tmp_dir.name) / "altered_vs_issued.pdf"
        generate_offer_pdf(
            pdf_path,
            company_name="Northstar Technologies",
            legal_entity_name="Northstar Technologies Pvt. Ltd.",
            offer_code="NS-2026-COMP-777",
            candidate_name="Aarav Mehta",
            candidate_email="candidate@demo.offertrust.local",
            designation="Staff Engineer",
            department="Engineering",
            work_location="Bengaluru, India",
            issue_date="2026-11-29",
            joining_date="2027-02-01",
            annual_ctc="3900000",
            base_salary="3300000",
            variable_comp="400000",
            joining_bonus="200000",
            benefits_text="Health",
            signatory_name="Priya Nair",
            signatory_designation="VP",
            company_contact="hr@northstar-tech.example",
            is_demo=True,
        )
        with open(pdf_path, "rb") as f:
            up_res = self.client.post(
                "/api/v1/offers/upload",
                headers=self._auth_headers(cand_tok),
                files={"file": ("altered_vs_issued.pdf", f, "application/pdf")},
            )
        self.assertEqual(up_res.status_code, 201, up_res.text)
        body = up_res.json()
        self.assertEqual(body["overall_status"], "suspicious_review_required")
        self.assertIn("verification_explanation", body)
        exp = body["verification_explanation"]
        self.assertTrue(len(exp["what_was_checked"]) >= 4)
        self.assertTrue(any("annual_ctc" in m for m in exp["did_not_match"]))
        self.assertTrue(len(exp["unverified"]) >= 1)
        self.assertTrue(len(exp["status_reason"]) > 10)

    def test_02_hr_invitation_acceptance_and_permissions_update(self) -> None:
        # Register a new HR user
        reg = self.client.post(
            "/api/v1/auth/register",
            json={
                "email": "invited.hr@northstar-tech.example",
                "password": "OfferTrust!NewHR26",
                "full_name": "Invited HR",
                "role": "hr",
            },
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        self.client.cookies.clear()
        new_hr_tok = reg.json()["token"]

        admin_tok = self._login("admin@northstar-tech.example", "OfferTrust!Comp2026")
        inv_res = self.client.post(
            "/api/v1/organizations/1/invitations",
            headers=self._auth_headers(admin_tok),
            json={"invited_email": "invited.hr@northstar-tech.example", "role": "hr"},
        )
        self.assertEqual(inv_res.status_code, 201, inv_res.text)
        inv_token = inv_res.json()["token"]

        # New HR lists their pending invitations and accepts
        mine = self.client.get("/api/v1/organizations/invitations/mine", headers=self._auth_headers(new_hr_tok))
        self.assertEqual(mine.status_code, 200)
        self.assertEqual(len(mine.json()["items"]), 1)

        acc = self.client.post(
            f"/api/v1/organizations/invitations/{inv_token}/accept",
            headers=self._auth_headers(new_hr_tok),
        )
        self.assertEqual(acc.status_code, 200, acc.text)
        self.assertEqual(acc.json()["status"], "accepted")

        # Company admin updates member permissions
        mems = self.client.get("/api/v1/organizations/1/members", headers=self._auth_headers(admin_tok)).json()["items"]
        target_mem = next(m for m in mems if m["email"] == "invited.hr@northstar-tech.example")
        perm_res = self.client.put(
            f"/api/v1/organizations/1/members/{target_mem['id']}/permissions",
            headers=self._auth_headers(admin_tok),
            json={"role": "signatory", "can_issue": True, "can_attest": True, "can_manage_members": False, "is_authorized_signatory": True},
        )
        self.assertEqual(perm_res.status_code, 200, perm_res.text)
        self.assertEqual(perm_res.json()["role"], "signatory")
        self.assertTrue(perm_res.json()["is_authorized_signatory"])

    def test_03_placement_role_stats_and_student_consent_toggle(self) -> None:
        coord_tok = self._login("coordinator@oist-demo.edu.example", "OfferTrust!Place2026")
        ov = self.client.get("/api/v1/placement/overview", headers=self._auth_headers(coord_tok))
        self.assertEqual(ov.status_code, 200, ov.text)
        data = ov.json()
        self.assertIn("role_stats", data)
        self.assertIn("verification_alerts", data)
        self.assertTrue(len(data["role_stats"]) >= 1)

        # Student 2 toggles comp_visibility_consent
        cand2_tok = self._login("candidate2@demo.offertrust.local", "OfferTrust!Cand2026")
        tog = self.client.put(
            "/api/v1/placement/my-consent",
            headers=self._auth_headers(cand2_tok),
            json={"comp_visibility_consent": True},
        )
        self.assertEqual(tog.status_code, 200, tog.text)
        self.assertTrue(tog.json()["comp_visibility_consent"])

    def test_04_fraud_party_clarification(self) -> None:
        cand_tok = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        rep = self.client.post(
            "/api/v1/fraud/reports",
            headers=self._auth_headers(cand_tok),
            json={
                "category": "fake_recruiter",
                "organization_name": "Fake Corp",
                "suspected_domain": "fake-corp.example",
                "description": "Recruiter asked for processing fee before interview.",
            },
        )
        self.assertEqual(rep.status_code, 201, rep.text)
        rep_id = rep.json()["id"]

        clar = self.client.post(
            f"/api/v1/fraud/reports/{rep_id}/clarification",
            headers=self._auth_headers(cand_tok),
            json={"content": "Additional context: recruiter used WhatsApp number +91-9999900000."},
        )
        self.assertEqual(clar.status_code, 201, clar.text)
        det = self.client.get(f"/api/v1/fraud/reports/{rep_id}", headers=self._auth_headers(cand_tok))
        self.assertEqual(det.status_code, 200)
        self.assertTrue(any(n["note_type"] == "party_response" for n in det.json()["notes"]))

    def test_05_demo_reset_preserves_non_demo_users(self) -> None:
        from app.core.database import get_db
        from app.services.seed_demo import reset_demo_data

        # Create a non-demo candidate account
        reg = self.client.post(
            "/api/v1/auth/register",
            json={
                "email": "real.user.preserved@example.com",
                "password": "OfferTrust!Real2026",
                "full_name": "Real User",
                "role": "candidate",
            },
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        self.client.cookies.clear()

        # Reset demo data and verify non-demo user survives while demo data is re-seeded
        res = reset_demo_data(confirm=True)
        self.assertEqual(res["status"], "seeded")
        with get_db() as conn:
            u = conn.execute("SELECT id, is_demo FROM users WHERE email = 'real.user.preserved@example.com'").fetchone()
            self.assertIsNotNone(u)
            self.assertEqual(u["is_demo"], 0)

    def test_06_performance_security_headers_and_indexes(self) -> None:
        from app.core.database import get_db

        # Verify hardened security and cross-origin isolation headers on health endpoint
        resp = self.client.get("/api/v1/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("X-Permitted-Cross-Domain-Policies"), "none")
        self.assertEqual(resp.headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))

        # Verify performance migration indexes exist in sqlite_master
        with get_db() as conn:
            idx_names = {
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
            }
        for expected_idx in ("idx_offers_candidate", "idx_offers_org", "idx_documents_sha256", "idx_sessions_token_hash"):
            self.assertIn(expected_idx, idx_names)

        # Verify consolidated platform overview & fraud graph work cleanly for super admin
        sa_tok = self._login("superadmin@demo.offertrust.local", "OfferTrust!Super2026")
        plat = self.client.get("/api/v1/analytics/platform", headers=self._auth_headers(sa_tok))
        self.assertEqual(plat.status_code, 200, plat.text)
        self.assertGreaterEqual(plat.json()["total_offers"], 1)

        graph = self.client.get("/api/v1/fraud/graph", headers=self._auth_headers(sa_tok))
        self.assertEqual(graph.status_code, 200, graph.text)
        self.assertGreaterEqual(len(graph.json()["nodes"]), 1)


if __name__ == "__main__":
    unittest.main()

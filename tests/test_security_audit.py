"""Comprehensive Security, Privacy & Abuse-Resistance Test Suite (15 Categories)."""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

_tmp_dir = tempfile.TemporaryDirectory()
os.environ["OFFERTRUST_STORAGE_DIR"] = str(Path(_tmp_dir.name) / "storage")
os.environ["OFFERTRUST_DB_PATH"] = str(Path(_tmp_dir.name) / "test_security_audit.db")
os.environ["OFFERTRUST_AUTO_SEED"] = "0"
os.environ["OFFERTRUST_ENV"] = "development"

from fastapi.testclient import TestClient

from app.core.database import get_db
from app.core.migrations import run_migrations
from app.main import app
from app.services.seed_demo import seed_demo_data


class OfferTrustSecurityAuditSuite(unittest.TestCase):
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

    def _h(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def test_01_unauthenticated_api_access_denied(self) -> None:
        self.client.cookies.clear()
        for method, path in [
            ("GET", "/api/v1/auth/me"),
            ("GET", "/api/v1/offers"),
            ("GET", "/api/v1/compensation/consents"),
            ("GET", "/api/v1/placement/overview"),
            ("GET", "/api/v1/fraud/investigations"),
            ("GET", "/api/v1/security/events"),
        ]:
            res = self.client.request(method, path)
            self.assertEqual(res.status_code, 401, f"{method} {path} returned {res.status_code}")

    def test_02_candidate_to_candidate_idor_blocked(self) -> None:
        cand2 = self._login("candidate2@demo.offertrust.local", "OfferTrust!Cand2026")
        cand1 = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        cand1_offers = self.client.get("/api/v1/offers", headers=self._h(cand1)).json()["items"]
        target_id = cand1_offers[0]["id"]

        res = self.client.get(f"/api/v1/offers/{target_id}", headers=self._h(cand2))
        self.assertEqual(res.status_code, 403)
        res_pdf = self.client.get(f"/api/v1/offers/{target_id}/download-pdf", headers=self._h(cand2))
        self.assertEqual(res_pdf.status_code, 403)

    def test_03_cross_company_data_access_blocked(self) -> None:
        vertex_hr = self._login("hr@vertex-digital.example", "OfferTrust!HR2026")
        # Org 1 is Northstar Technologies
        res_mem = self.client.get("/api/v1/organizations/1/members", headers=self._h(vertex_hr))
        self.assertEqual(res_mem.status_code, 403)
        res_inv = self.client.get("/api/v1/organizations/1/invitations", headers=self._h(vertex_hr))
        self.assertEqual(res_inv.status_code, 403)

    def test_04_cross_institution_placement_access_blocked(self) -> None:
        oist_coord = self._login("coordinator@oist-demo.edu.example", "OfferTrust!Place2026")
        # Institution 2 is Apex Demo Institute
        res = self.client.get("/api/v1/placement/overview?institution_id=2", headers=self._h(oist_coord))
        self.assertEqual(res.status_code, 403)
        res_rec = self.client.get("/api/v1/placement/records?institution_id=2", headers=self._h(oist_coord))
        self.assertEqual(res_rec.status_code, 403)
        # Placement coordinator cannot access raw offers or documents
        self.assertEqual(self.client.get("/api/v1/offers", headers=self._h(oist_coord)).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/documents/duplicates", headers=self._h(oist_coord)).status_code, 403)

    def test_05_06_07_compensation_unauthorized_expired_revoked_and_revoked_member(self) -> None:
        cand1 = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        vertex_hr = self._login("hr@vertex-digital.example", "OfferTrust!HR2026")
        northstar_hr = self._login("hr@northstar-tech.example", "OfferTrust!HR2026")

        offers = self.client.get("/api/v1/offers", headers=self._h(cand1)).json()["items"]
        offer_id = offers[0]["id"]

        # Create consent only for Vertex HR with only has_other_offer + designation
        grant = self.client.post(
            "/api/v1/compensation/consents",
            headers=self._h(cand1),
            json={
                "offer_id": offer_id,
                "recipient_email": "hr@vertex-digital.example",
                "purpose": "Security test grant",
                "allowed_fields": ["has_other_offer", "designation"],
                "access_mode": "24h",
            },
        )
        self.assertEqual(grant.status_code, 201, grant.text)
        grant_id = grant.json()["id"]

        # Unauthorized third-party HR (Northstar) denied
        self.assertEqual(self.client.get(f"/api/v1/compensation/consents/{grant_id}", headers=self._h(northstar_hr)).status_code, 403)

        # Authorized HR sees ONLY allowed fields (no annual_ctc, no base_salary)
        ok_res = self.client.get(f"/api/v1/compensation/consents/{grant_id}", headers=self._h(vertex_hr))
        self.assertEqual(ok_res.status_code, 200)
        disclosed = ok_res.json()["disclosed_data"]
        self.assertIn("has_other_offer", disclosed)
        self.assertIn("designation", disclosed)
        self.assertNotIn("annual_ctc", disclosed)
        self.assertNotIn("base_salary", disclosed)

        # Expired consent blocked
        with get_db() as conn:
            conn.execute("UPDATE consent_grants SET expires_at = '2020-01-01T00:00:00+00:00' WHERE id = ?", (grant_id,))
        self.assertEqual(self.client.get(f"/api/v1/compensation/consents/{grant_id}", headers=self._h(vertex_hr)).status_code, 403)

        # Restore expiry then revoke consent -> blocked
        with get_db() as conn:
            conn.execute("UPDATE consent_grants SET expires_at = '2099-01-01T00:00:00+00:00', status = 'active' WHERE id = ?", (grant_id,))
        self.assertEqual(self.client.post(f"/api/v1/compensation/consents/{grant_id}/revoke", headers=self._h(cand1)).status_code, 200)
        self.assertEqual(self.client.get(f"/api/v1/compensation/consents/{grant_id}", headers=self._h(vertex_hr)).status_code, 403)

    def test_08_unauthorized_offer_modification_blocked(self) -> None:
        cand1 = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        offers = self.client.get("/api/v1/offers", headers=self._h(cand1)).json()["items"]
        verified_offer = next(o for o in offers if o["overall_status"] == "verified")

        # Candidate cannot tamper with verified offer fields
        tamper = self.client.put(
            f"/api/v1/offers/{verified_offer['id']}/fields",
            headers=self._h(cand1),
            json={"annual_ctc": "99999999", "change_reason": "Tamper test"},
        )
        self.assertEqual(tamper.status_code, 403)

        # Candidate cannot mark offer withdrawn
        wd = self.client.post(
            f"/api/v1/offers/{verified_offer['id']}/lifecycle",
            headers=self._h(cand1),
            json={"new_status": "withdrawn", "reason": "Trying to withdraw"},
        )
        self.assertEqual(wd.status_code, 403)

    def test_09_10_malicious_oversized_and_empty_uploads_rejected(self) -> None:
        cand1 = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")

        # 1. PDF with embedded /JavaScript
        js_pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%EOF"
        r1 = self.client.post("/api/v1/offers/upload", headers=self._h(cand1), files={"file": ("../../evil.pdf", js_pdf, "application/pdf")})
        self.assertEqual(r1.status_code, 400)

        # 2. Double extension / MIME mismatch
        r2 = self.client.post("/api/v1/offers/upload", headers=self._h(cand1), files={"file": ("offer.pdf.exe", b"MZ\x90\x00test", "application/pdf")})
        self.assertEqual(r2.status_code, 400)

        # 3. Empty file
        r3 = self.client.post("/api/v1/offers/upload", headers=self._h(cand1), files={"file": ("empty.pdf", b"", "application/pdf")})
        self.assertEqual(r3.status_code, 400)

        # 4. Oversized (> 10 MB)
        big_pdf = b"%PDF-1.4\n" + (b"A" * (10 * 1024 * 1024 + 64))
        r4 = self.client.post("/api/v1/offers/upload", headers=self._h(cand1), files={"file": ("huge.pdf", big_pdf, "application/pdf")})
        self.assertEqual(r4.status_code, 400)

    def test_11_invalid_auth_password_reset_token_and_priv_esc_blocked(self) -> None:
        self.client.cookies.clear()
        # Self-registering as investigator or super_admin must be blocked
        for role in ("investigator", "super_admin"):
            r = self.client.post(
                "/api/v1/auth/register",
                json={"email": f"hacker_{role}@example.com", "password": "Password!123", "full_name": "Hacker", "role": role},
            )
            self.assertEqual(r.status_code, 403)

        # Direct password reset without valid token must fail
        bad_reset = self.client.post(
            "/api/v1/auth/password-reset",
            json={"email": "superadmin@demo.offertrust.local", "reset_token": "forged_token_1234567890", "new_password": "Hacked!1234"},
        )
        self.assertEqual(bad_reset.status_code, 400)

        # Valid token request + single-use enforcement
        req = self.client.post("/api/v1/auth/password-reset/request", json={"email": "candidate2@demo.offertrust.local"})
        self.assertEqual(req.status_code, 200)
        tok = req.json().get("dev_reset_token")
        self.assertTrue(tok)
        ok_reset = self.client.post(
            "/api/v1/auth/password-reset",
            json={"email": "candidate2@demo.offertrust.local", "reset_token": tok, "new_password": "OfferTrust!Cand2026"},
        )
        self.assertEqual(ok_reset.status_code, 200)
        # Reusing the same token must fail
        reuse = self.client.post(
            "/api/v1/auth/password-reset",
            json={"email": "candidate2@demo.offertrust.local", "reset_token": tok, "new_password": "OfferTrust!Cand2026"},
        )
        self.assertEqual(reuse.status_code, 400)

    def test_12_13_unauthorized_investigator_appeal_and_registry_blocked(self) -> None:
        cand1 = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        cand2 = self._login("candidate2@demo.offertrust.local", "OfferTrust!Cand2026")

        # Candidate cannot list investigations or fraud graph
        self.assertEqual(self.client.get("/api/v1/fraud/investigations", headers=self._h(cand1)).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/fraud/graph", headers=self._h(cand1)).status_code, 403)

        # Candidate cannot modify registry / blacklist
        self.assertEqual(
            self.client.post("/api/v1/registry/1/visibility", headers=self._h(cand1), json={"visibility_status": "dismissed"}).status_code,
            403,
        )

        # Candidate2 cannot appeal an investigation they are not party to
        ap_idor = self.client.post(
            "/api/v1/fraud/appeals",
            headers=self._h(cand2),
            json={"investigation_id": 1, "reason": "Unauthorized third-party appeal attempt"},
        )
        self.assertEqual(ap_idor.status_code, 403)

    def test_14_sensitive_data_leakage_prevented(self) -> None:
        cand1 = self._login("candidate@demo.offertrust.local", "OfferTrust!Cand2026")
        # Non-member viewing org 1 must not receive DNS challenge tokens or member emails
        org_res = self.client.get("/api/v1/organizations/1", headers=self._h(cand1))
        self.assertEqual(org_res.status_code, 200)
        self.assertEqual(org_res.json()["domains"], [])
        self.assertEqual(org_res.json()["members"], [])

        # Public credential verify must never expose salary or candidate email
        creds = self.client.get("/api/v1/credentials", headers=self._h(cand1)).json()["items"]
        uid = creds[0]["credential_uid"]
        self.client.cookies.clear()
        pub = self.client.get(f"/api/v1/credentials/{uid}/verify").json()
        self.assertNotIn("annual_ctc", pub)
        self.assertNotIn("base_salary", pub)
        self.assertNotIn("candidate_email", pub)

    def test_15_audit_trail_append_only_integrity(self) -> None:
        with get_db() as conn:
            row = conn.execute("SELECT id FROM audit_events LIMIT 1").fetchone()
            self.assertIsNotNone(row)
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE audit_events SET result = 'tampered' WHERE id = ?", (row["id"],))
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM audit_events WHERE id = ?", (row["id"],))


if __name__ == "__main__":
    unittest.main()

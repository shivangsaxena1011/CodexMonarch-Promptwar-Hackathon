"""Issuer Attestation Router (/api/v1/issuer) — HR verification inbox, confirm & reject workflows."""
from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.core.audit import create_notification, log_audit_event
from app.core.database import get_db
from app.core.security import (
    ROLE_COMPANY_ADMIN,
    ROLE_HR,
    ROLE_SUPER_ADMIN,
    assert_org_membership,
    decrypt_field,
    require_roles,
    utc_now_iso,
)
from app.services.credentials_service import issue_verifiable_credential

router = APIRouter(prefix="/issuer", tags=["Issuer Attestations"])


class ConfirmAttestationBody(BaseModel):
    confirmed_fields: dict[str, Any] = Field(default_factory=lambda: {"issuance": True, "compensation": True})
    remarks: Optional[str] = "Offer issuance and compensation confirmed against HR records."


class RejectAttestationBody(BaseModel):
    remarks: str = Field(..., min_length=3, max_length=500)
    confirmed_issuer_mismatch: bool = True


@router.get("/verification-requests")
def list_verification_requests(
    status_filter: Optional[str] = None,
    user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """List pending or filtered issuer verification requests for HR / Company Administrators."""
    with get_db() as conn:
        clauses = ["1=1"]
        params: list[Any] = []
        if user["role"] != ROLE_SUPER_ADMIN:
            org_ids = [m["organization_id"] for m in user["organizations"]]
            if not org_ids:
                return {"items": []}
            clauses.append(f"ia.organization_id IN ({','.join('?' for _ in org_ids)})")
            params.extend(org_ids)
        if status_filter:
            clauses.append("ia.status = ?")
            params.append(status_filter)

        rows = conn.execute(
            f"""
            SELECT ia.*, o.offer_code, o.candidate_name, o.candidate_email, o.designation,
                   o.issue_date, o.joining_date, o.annual_ctc_enc, o.base_salary_enc, o.overall_status, o.lifecycle_status,
                   org.name AS organization_name
            FROM issuer_attestations ia
            JOIN offers o ON o.id = ia.offer_id
            JOIN organizations org ON org.id = ia.organization_id
            WHERE {' AND '.join(clauses)}
            ORDER BY ia.id DESC
            """,
            params,
        ).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["annual_ctc"] = decrypt_field(d.pop("annual_ctc_enc", None))
        d["base_salary"] = decrypt_field(d.pop("base_salary_enc", None))
        d["confirmed_fields"] = json.loads(d.pop("confirmed_fields_json", "{}"))
        items.append(d)
    return {"items": items}


@router.get("/attestations")
def list_attestations(user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Alias to list verification requests under the attestations endpoint."""
    return list_verification_requests(user=user)


@router.post("/attestations/{attestation_id}/confirm")
def confirm_attestation(
    attestation_id: int,
    body: ConfirmAttestationBody,
    request: Request,
    user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Authorized HR confirms offer issuance -> updates Verification Status to 'verified' WITHOUT overwriting Offer Lifecycle Status."""
    now = utc_now_iso()
    with get_db() as conn:
        att = conn.execute("SELECT * FROM issuer_attestations WHERE id = ?", (attestation_id,)).fetchone()
        if not att:
            raise HTTPException(status_code=404, detail="Attestation request not found.")
        assert_org_membership(user, att["organization_id"], request)

        offer = conn.execute("SELECT candidate_id, offer_code, company_name, overall_status, lifecycle_status FROM offers WHERE id = ?", (att["offer_id"],)).fetchone()
        prev_ver = offer["overall_status"] if offer else "pending_issuer_verification"

        conn.execute(
            "UPDATE issuer_attestations SET status = 'confirmed', reviewed_by = ?, confirmed_fields_json = ?, remarks = ?, decided_at = ? WHERE id = ?",
            (user["id"], json.dumps(body.confirmed_fields), body.remarks, now, attestation_id),
        )
        # Preserve lifecycle_status (offered/accepted/etc.) — strictly separate from verification status!
        conn.execute(
            "UPDATE offers SET overall_status = 'verified', updated_at = ? WHERE id = ?",
            (now, att["offer_id"]),
        )
        conn.execute(
            "INSERT INTO offer_status_history (offer_id, status_type, previous_status, new_status, updated_by, reason, created_at) VALUES (?, 'verification', ?, 'verified', ?, ?, ?)",
            (att["offer_id"], prev_ver, user["id"], body.remarks or "Issuer confirmed", now),
        )
        conn.execute(
            "UPDATE verification_checks SET issuer_confirmation_status = 'confirmed' WHERE offer_id = ?",
            (att["offer_id"],),
        )

    cred = issue_verifiable_credential(
        offer_id=att["offer_id"],
        organization_id=att["organization_id"],
        attestation_id=attestation_id,
        actor_id=user["id"],
    )

    if offer and offer["candidate_id"]:
        create_notification(
            user_id=offer["candidate_id"],
            title="Offer Verified by Issuer",
            message=f"{offer['company_name']} confirmed Offer {offer['offer_code']}. Your signed verification credential ({cred['credential_uid']}) is ready.",
            category="verified",
            link_path="/candidate/wallet",
        )

    log_audit_event(action="issuer_attestation_confirmed", target_resource="issuer_attestation", target_id=attestation_id, actor_id=user["id"], actor_role=user["role"], context={"offer_id": att["offer_id"], "credential_uid": cred["credential_uid"]})
    return {
        "attestation_id": attestation_id,
        "status": "confirmed",
        "offer_status": "verified",
        "lifecycle_status": offer["lifecycle_status"] if offer else "offered",
        "credential": cred,
    }


@router.post("/attestations/{attestation_id}/reject")
def reject_attestation(
    attestation_id: int,
    body: RejectAttestationBody,
    request: Request,
    user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Authorized HR rejects offer issuance, recording mismatch reason and transitioning status to rejected."""
    now = utc_now_iso()
    with get_db() as conn:
        att = conn.execute("SELECT * FROM issuer_attestations WHERE id = ?", (attestation_id,)).fetchone()
        if not att:
            raise HTTPException(status_code=404, detail="Attestation request not found.")
        assert_org_membership(user, att["organization_id"], request)

        offer = conn.execute("SELECT candidate_id, offer_code, company_name, overall_status FROM offers WHERE id = ?", (att["offer_id"],)).fetchone()
        prev_ver = offer["overall_status"] if offer else "pending_issuer_verification"

        conn.execute(
            "UPDATE issuer_attestations SET status = 'rejected', reviewed_by = ?, remarks = ?, decided_at = ? WHERE id = ?",
            (user["id"], body.remarks, now, attestation_id),
        )
        new_offer_status = "rejected"
        conn.execute("UPDATE offers SET overall_status = ?, updated_at = ? WHERE id = ?", (new_offer_status, now, att["offer_id"]))
        conn.execute(
            "INSERT INTO offer_status_history (offer_id, status_type, previous_status, new_status, updated_by, reason, created_at) VALUES (?, 'verification', ?, ?, ?, ?, ?)",
            (att["offer_id"], prev_ver, new_offer_status, user["id"], body.remarks, now),
        )
        if body.confirmed_issuer_mismatch:
            conn.execute(
                "UPDATE verification_checks SET issuer_confirmation_status = 'rejected_mismatch', duplicate_detection_status = 'confirmed_issuer_mismatch' WHERE offer_id = ?",
                (att["offer_id"],),
            )

    if offer and offer["candidate_id"]:
        create_notification(
            user_id=offer["candidate_id"],
            title="Offer Verification Rejected",
            message=f"{offer['company_name']} rejected verification for Offer {offer['offer_code']}: {body.remarks}",
            category="warning",
        )

    log_audit_event(action="issuer_attestation_rejected", target_resource="issuer_attestation", target_id=attestation_id, actor_id=user["id"], actor_role=user["role"], context={"offer_id": att["offer_id"], "remarks": body.remarks})
    return {"attestation_id": attestation_id, "status": "rejected", "offer_status": new_offer_status}

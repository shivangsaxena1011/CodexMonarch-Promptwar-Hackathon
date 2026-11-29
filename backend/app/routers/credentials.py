"""Module D: Verifiable Credentials & Public QR Verification Router (/api/v1/credentials)."""
from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.core.audit import log_audit_event
from app.core.database import get_db
from app.core.security import (
    ROLE_CANDIDATE,
    ROLE_COMPANY_ADMIN,
    ROLE_HR,
    ROLE_INVESTIGATOR,
    ROLE_SUPER_ADMIN,
    assert_org_membership,
    get_current_user,
    require_roles,
    utc_now_iso,
)
from app.services.credentials_service import verify_credential_public

router = APIRouter(prefix="/credentials", tags=["Verifiable Credentials"])


class RevokeCredentialBody(BaseModel):
    reason: str = Field(..., min_length=3, max_length=300)


@router.get("")
def list_credentials(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """List verifiable credentials scoped by the authenticated role."""
    with get_db() as conn:
        if user["role"] == ROLE_CANDIDATE:
            rows = conn.execute(
                """
                SELECT c.id, c.credential_uid, c.offer_id, c.issuer_did, c.issued_at, c.expires_at, c.algorithm, c.canonical_hash,
                       cs.status AS credential_status, cs.revocation_reason,
                       o.offer_code, o.company_name, o.designation
                FROM credentials c
                JOIN credential_status cs ON cs.credential_id = c.id
                JOIN offers o ON o.id = c.offer_id
                WHERE o.candidate_id = ? OR o.created_by = ?
                ORDER BY c.id DESC
                """,
                (user["id"], user["id"]),
            ).fetchall()
        elif user["role"] in (ROLE_HR, ROLE_COMPANY_ADMIN):
            org_ids = [m["organization_id"] for m in user["organizations"]]
            if not org_ids:
                return {"items": []}
            rows = conn.execute(
                f"""
                SELECT c.id, c.credential_uid, c.offer_id, c.issuer_did, c.issued_at, c.expires_at, c.algorithm, c.canonical_hash,
                       cs.status AS credential_status, cs.revocation_reason,
                       o.offer_code, o.company_name, o.designation, o.candidate_name
                FROM credentials c
                JOIN credential_status cs ON cs.credential_id = c.id
                JOIN offers o ON o.id = c.offer_id
                WHERE c.organization_id IN ({','.join('?' for _ in org_ids)})
                ORDER BY c.id DESC
                """,
                org_ids,
            ).fetchall()
        elif user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN):
            rows = conn.execute(
                """
                SELECT c.id, c.credential_uid, c.offer_id, c.issuer_did, c.issued_at, c.expires_at, c.algorithm, c.canonical_hash,
                       cs.status AS credential_status, cs.revocation_reason,
                       o.offer_code, o.company_name, o.designation, o.candidate_name
                FROM credentials c
                JOIN credential_status cs ON cs.credential_id = c.id
                JOIN offers o ON o.id = c.offer_id
                ORDER BY c.id DESC LIMIT 100
                """
            ).fetchall()
        else:
            raise HTTPException(status_code=403, detail="Insufficient permissions to list platform credentials.")
    return {"items": [dict(r) for r in rows]}


@router.get("/{credential_uid}/verify")
def public_verify_credential(credential_uid: str) -> dict[str, Any]:
    """Public, zero-knowledge Ed25519 cryptographic credential verification with real-time tamper detection."""
    res = verify_credential_public(credential_uid)
    if not res:
        raise HTTPException(status_code=404, detail="Verification credential not found.")
    return res


@router.get("/{credential_uid}/status")
def public_credential_status(credential_uid: str) -> dict[str, Any]:
    """Public lightweight check of signature validity and revocation status."""
    res = public_verify_credential(credential_uid)
    return {
        "credential_uid": res["credential_uid"],
        "signature_valid": res["signature_valid"],
        "current_status": res["current_status"],
        "revocation_reason": res["revocation_reason"],
        "expires_at": res["expires_at"],
        "verified_at": res["verified_at"],
    }


@router.get("/{credential_uid}")
def get_credential_detail(credential_uid: str, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Return full credential verification payload for authenticated users."""
    res = verify_credential_public(credential_uid)
    if not res:
        raise HTTPException(status_code=404, detail="Credential not found.")
    return res


@router.post("/{credential_uid}/revoke")
def revoke_credential(
    credential_uid: str,
    body: RevokeCredentialBody,
    request: Request,
    user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Revoke an issued credential and immediately invalidate public verification caches."""
    now = utc_now_iso()
    with get_db() as conn:
        cred = conn.execute("SELECT id, organization_id, offer_id FROM credentials WHERE credential_uid = ?", (credential_uid,)).fetchone()
        if not cred:
            raise HTTPException(status_code=404, detail="Credential not found.")
        assert_org_membership(user, cred["organization_id"], request)
        conn.execute(
            "UPDATE credential_status SET status = 'revoked', revocation_reason = ?, updated_by = ?, updated_at = ? WHERE credential_id = ?",
            (body.reason, user["id"], now, cred["id"]),
        )
    log_audit_event(action="credential_revoked", target_resource="credential", target_id=credential_uid, actor_id=user["id"], actor_role=user["role"], context={"reason": body.reason})
    return {"credential_uid": credential_uid, "status": "revoked", "reason": body.reason}

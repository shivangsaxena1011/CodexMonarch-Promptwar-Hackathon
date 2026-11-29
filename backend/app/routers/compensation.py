"""Module E + PromptWars Req 4: Consent-Based Compensation & Multi-Offer Verification Exchange (/api/v1/compensation)."""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.core.audit import create_notification, log_audit_event, log_security_event
from app.core.database import get_db
from app.core.security import (
    ROLE_CANDIDATE,
    ROLE_COMPANY_ADMIN,
    ROLE_HR,
    ROLE_SUPER_ADMIN,
    decrypt_field,
    get_current_user,
    require_roles,
    utc_now_iso,
)

router = APIRouter(prefix="/compensation", tags=["Consent-Based Compensation & Multi-Offer Exchange"])

SHAREABLE_FIELDS = {
    "has_other_offer",
    "company_name",
    "designation",
    "base_salary",
    "variable_comp",
    "joining_bonus",
    "annual_ctc",
    "joining_date",
    "lifecycle_status",
    "overall_status",
}


class CreateCompRequestBody(BaseModel):
    offer_id: Optional[int] = None
    candidate_email: Optional[str] = None
    requested_fields: list[str] = Field(..., min_items=1)
    purpose: str = Field(..., min_length=5, max_length=400)


class RespondCompRequestBody(BaseModel):
    approve: bool
    allowed_fields: list[str] = Field(default_factory=list)
    access_mode: str = Field(default="24h")
    custom_hours: Optional[int] = Field(default=None, ge=1, le=720)


class DirectShareConsentBody(BaseModel):
    offer_id: int
    recipient_email: str
    purpose: str = Field(..., min_length=5, max_length=400)
    allowed_fields: list[str] = Field(..., min_items=1)
    access_mode: str = Field(default="24h")
    custom_hours: Optional[int] = Field(default=None, ge=1, le=720)


def _compute_expiry(access_mode: str, custom_hours: Optional[int]) -> tuple[str, Optional[int]]:
    """Compute expiration ISO timestamp and maximum allowed views based on selected access mode."""
    now_dt = datetime.now(timezone.utc)
    if access_mode == "one_time":
        return (now_dt + timedelta(hours=48)).replace(microsecond=0).isoformat(), 1
    if access_mode == "24h":
        return (now_dt + timedelta(hours=24)).replace(microsecond=0).isoformat(), None
    if access_mode == "7d":
        return (now_dt + timedelta(days=7)).replace(microsecond=0).isoformat(), None
    hrs = min(max(custom_hours or 24, 1), 720)
    return (now_dt + timedelta(hours=hrs)).replace(microsecond=0).isoformat(), None


@router.get("/requests")
def list_compensation_requests(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Retrieve incoming or outgoing compensation/multi-offer verification requests for the authenticated user."""
    with get_db() as conn:
        if user["role"] == ROLE_CANDIDATE:
            rows = conn.execute(
                """
                SELECT cr.*, o.offer_code, o.company_name, o.designation,
                       u.full_name AS requester_name, u.email AS requester_email,
                       org.name AS requester_org_name
                FROM compensation_requests cr
                JOIN offers o ON o.id = cr.offer_id
                JOIN users u ON u.id = cr.requester_id
                JOIN organizations org ON org.id = cr.requester_org_id
                WHERE cr.candidate_id = ?
                ORDER BY cr.id DESC
                """,
                (user["id"],),
            ).fetchall()
        elif user["role"] in (ROLE_HR, ROLE_COMPANY_ADMIN):
            rows = conn.execute(
                """
                SELECT cr.*, o.offer_code, o.company_name, o.designation,
                       c.full_name AS candidate_name, org.name AS requester_org_name
                FROM compensation_requests cr
                JOIN offers o ON o.id = cr.offer_id
                JOIN users c ON c.id = cr.candidate_id
                JOIN organizations org ON org.id = cr.requester_org_id
                WHERE cr.requester_id = ?
                ORDER BY cr.id DESC
                """,
                (user["id"],),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT cr.*, o.offer_code, o.company_name, org.name AS requester_org_name
                FROM compensation_requests cr
                JOIN offers o ON o.id = cr.offer_id
                JOIN organizations org ON org.id = cr.requester_org_id
                ORDER BY cr.id DESC LIMIT 100
                """
            ).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["requested_fields"] = json.loads(d.pop("requested_fields_json", "[]"))
        items.append(d)
    return {"items": items}


@router.post("/requests", status_code=status.HTTP_201_CREATED)
def create_compensation_request(
    body: CreateCompRequestBody,
    user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """HR requests permission to verify compensation or check whether a candidate holds another offer."""
    invalid = [f for f in body.requested_fields if f not in SHAREABLE_FIELDS]
    if invalid:
        raise HTTPException(status_code=400, detail=f"Unsupported compensation/multi-offer fields: {invalid}")

    org_id = user.get("primary_org_id")
    if not org_id:
        raise HTTPException(status_code=400, detail="Your account must belong to an organization to request verification.")

    now = utc_now_iso()
    with get_db() as conn:
        offer = None
        if body.offer_id:
            offer = conn.execute("SELECT id, candidate_id, offer_code FROM offers WHERE id = ? AND deleted_at IS NULL", (body.offer_id,)).fetchone()
        elif body.candidate_email:
            cand = conn.execute("SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (body.candidate_email.strip(),)).fetchone()
            if cand:
                offer = conn.execute(
                    "SELECT id, candidate_id, offer_code FROM offers WHERE candidate_id = ? AND deleted_at IS NULL ORDER BY CASE WHEN overall_status='verified' THEN 0 ELSE 1 END, id DESC LIMIT 1",
                    (cand["id"],),
                ).fetchone()

        if not offer or not offer["candidate_id"]:
            raise HTTPException(status_code=404, detail="Target candidate or offer not found.")

        cur = conn.execute(
            """
            INSERT INTO compensation_requests
                (offer_id, candidate_id, requester_id, requester_org_id, requested_fields_json, purpose, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (offer["id"], offer["candidate_id"], user["id"], org_id, json.dumps(body.requested_fields), body.purpose, now),
        )
        req_id = cur.lastrowid

    create_notification(
        user_id=offer["candidate_id"],
        title="Multi-Offer / Compensation Access Requested",
        message=f"{user['full_name']} requested permission to view: {', '.join(body.requested_fields)} (Purpose: {body.purpose}).",
        category="consent",
        link_path="/candidate/compensation",
    )
    log_audit_event(action="compensation_request_created", target_resource="compensation_request", target_id=req_id, actor_id=user["id"], actor_role=user["role"])
    return {"id": req_id, "status": "pending", "offer_id": offer["id"]}


@router.post("/requests/{request_id}/respond")
def respond_to_compensation_request(
    request_id: int,
    body: RespondCompRequestBody,
    user: dict = Depends(require_roles(ROLE_CANDIDATE, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Approve or reject a compensation access request with granular field permissions and time bounds."""
    now = utc_now_iso()
    with get_db() as conn:
        req = conn.execute("SELECT * FROM compensation_requests WHERE id = ?", (request_id,)).fetchone()
        if not req:
            raise HTTPException(status_code=404, detail="Compensation request not found.")
        if user["role"] == ROLE_CANDIDATE and req["candidate_id"] != user["id"]:
            raise HTTPException(status_code=403, detail="Access denied: not your compensation request.")

        if not body.approve:
            conn.execute("UPDATE compensation_requests SET status = 'rejected', responded_at = ? WHERE id = ?", (now, request_id))
            create_notification(
                user_id=req["requester_id"],
                title="Compensation / Multi-Offer Request Declined",
                message="The candidate declined your verification access request.",
                category="info",
            )
            log_audit_event(action="compensation_request_rejected", target_resource="compensation_request", target_id=request_id, actor_id=user["id"], actor_role=user["role"])
            return {"request_id": request_id, "status": "rejected"}

        clean_fields = [f for f in body.allowed_fields if f in SHAREABLE_FIELDS]
        if not clean_fields:
            raise HTTPException(status_code=400, detail="Select at least one valid field to share.")
        if body.access_mode not in ("one_time", "24h", "7d", "custom"):
            raise HTTPException(status_code=400, detail="Invalid access mode.")

        expires_at, max_views = _compute_expiry(body.access_mode, body.custom_hours)
        conn.execute("UPDATE compensation_requests SET status = 'approved', responded_at = ? WHERE id = ?", (now, request_id))

        g_cur = conn.execute(
            """
            INSERT INTO consent_grants
                (request_id, offer_id, candidate_id, recipient_id, recipient_org_id, purpose,
                 allowed_fields_json, access_mode, max_views, views_used, start_at, expires_at, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', ?)
            """,
            (
                request_id, req["offer_id"], req["candidate_id"], req["requester_id"], req["requester_org_id"],
                req["purpose"], json.dumps(clean_fields), body.access_mode, max_views, now, expires_at, now,
            ),
        )
        grant_id = g_cur.lastrowid

        rec = conn.execute("SELECT email FROM users WHERE id = ?", (req["requester_id"],)).fetchone()
        share_token = secrets.token_urlsafe(24)
        watermark = f"CONFIDENTIAL — Shared with {rec['email'] if rec else 'Recruiter'} via OfferTrust | Grant #{grant_id}"
        conn.execute(
            "INSERT INTO sharing_sessions (consent_grant_id, share_token, watermark_text, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (grant_id, share_token, watermark, now, expires_at),
        )

    create_notification(
        user_id=req["requester_id"],
        title="Compensation / Multi-Offer Consent Approved",
        message=f"Candidate approved field-level access ({', '.join(clean_fields)}) until {expires_at}.",
        category="verified",
        link_path="/hr/dashboard",
    )
    log_audit_event(action="consent_grant_created", target_resource="consent_grant", target_id=grant_id, actor_id=user["id"], actor_role=user["role"], context={"fields": clean_fields})
    return {"request_id": request_id, "consent_grant_id": grant_id, "allowed_fields": clean_fields, "expires_at": expires_at, "share_token": share_token}


@router.post("/consents", status_code=status.HTTP_201_CREATED)
def create_direct_consent_grant(
    body: DirectShareConsentBody,
    user: dict = Depends(require_roles(ROLE_CANDIDATE, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Issue a direct field-level consent grant with watermarked session token to a verified recipient."""
    clean_fields = [f for f in body.allowed_fields if f in SHAREABLE_FIELDS]
    if not clean_fields:
        raise HTTPException(status_code=400, detail="Select at least one valid field to share.")

    now = utc_now_iso()
    expires_at, max_views = _compute_expiry(body.access_mode, body.custom_hours)

    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ? AND deleted_at IS NULL", (body.offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        if user["role"] == ROLE_CANDIDATE and offer["candidate_id"] != user["id"] and offer["created_by"] != user["id"]:
            raise HTTPException(status_code=403, detail="Access denied: you do not own this offer.")

        rec = conn.execute("SELECT id, email, full_name FROM users WHERE LOWER(email) = LOWER(?)", (body.recipient_email.strip(),)).fetchone()
        if not rec:
            raise HTTPException(status_code=404, detail="Recipient user not found on OfferTrust.")

        rec_org = conn.execute("SELECT organization_id FROM organization_members WHERE user_id = ? AND is_active = 1 LIMIT 1", (rec["id"],)).fetchone()
        if rec_org:
            rec_org_id = rec_org["organization_id"]
        elif offer["organization_id"]:
            rec_org_id = offer["organization_id"]
        else:
            first_org = conn.execute("SELECT id FROM organizations ORDER BY id ASC LIMIT 1").fetchone()
            if not first_org:
                raise HTTPException(status_code=400, detail="No organization available for consent grant.")
            rec_org_id = first_org["id"]

        g_cur = conn.execute(
            """
            INSERT INTO consent_grants
                (offer_id, candidate_id, recipient_id, recipient_org_id, purpose,
                 allowed_fields_json, access_mode, max_views, views_used, start_at, expires_at, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', ?)
            """,
            (
                offer["id"], user["id"], rec["id"], rec_org_id, body.purpose,
                json.dumps(clean_fields), body.access_mode, max_views, now, expires_at, now,
            ),
        )
        grant_id = g_cur.lastrowid

        share_token = secrets.token_urlsafe(24)
        watermark = f"CONFIDENTIAL — Shared with {rec['email']} via OfferTrust | Grant #{grant_id}"
        conn.execute(
            "INSERT INTO sharing_sessions (consent_grant_id, share_token, watermark_text, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (grant_id, share_token, watermark, now, expires_at),
        )

    create_notification(
        user_id=rec["id"],
        title="Verified Offer / Compensation Shared With You",
        message=f"{user['full_name']} shared {', '.join(clean_fields)} for Offer {offer['offer_code']}.",
        category="consent",
        link_path="/hr/dashboard",
    )
    log_audit_event(action="direct_consent_grant_created", target_resource="consent_grant", target_id=grant_id, actor_id=user["id"], actor_role=user["role"], context={"recipient": rec["email"], "fields": clean_fields})
    return {"id": grant_id, "allowed_fields": clean_fields, "expires_at": expires_at, "share_token": share_token, "watermark": watermark}


@router.get("/consents")
def list_consents(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """List active and historical consent grants filtered by candidate or recipient scope."""
    with get_db() as conn:
        if user["role"] == ROLE_CANDIDATE:
            rows = conn.execute(
                """
                SELECT cg.*, o.offer_code, o.company_name, o.designation,
                       r.full_name AS recipient_name, r.email AS recipient_email,
                       org.name AS recipient_org_name
                FROM consent_grants cg
                JOIN offers o ON o.id = cg.offer_id
                JOIN users r ON r.id = cg.recipient_id
                JOIN organizations org ON org.id = cg.recipient_org_id
                WHERE cg.candidate_id = ?
                ORDER BY cg.id DESC
                """,
                (user["id"],),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT cg.*, o.offer_code, o.company_name, o.designation,
                       c.full_name AS candidate_name, r.email AS recipient_email,
                       org.name AS recipient_org_name
                FROM consent_grants cg
                JOIN offers o ON o.id = cg.offer_id
                JOIN users c ON c.id = cg.candidate_id
                JOIN users r ON r.id = cg.recipient_id
                JOIN organizations org ON org.id = cg.recipient_org_id
                WHERE cg.recipient_id = ? OR ? = 'super_admin'
                ORDER BY cg.id DESC
                """,
                (user["id"], user["role"]),
            ).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["allowed_fields"] = json.loads(d.pop("allowed_fields_json", "[]"))
        items.append(d)
    return {"items": items}


@router.post("/consents/{grant_id}/revoke")
def revoke_consent(grant_id: int, user: dict = Depends(require_roles(ROLE_CANDIDATE, ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Immediately revoke candidate consent grant and terminate all active sharing sessions."""
    now = utc_now_iso()
    with get_db() as conn:
        g = conn.execute("SELECT * FROM consent_grants WHERE id = ?", (grant_id,)).fetchone()
        if not g:
            raise HTTPException(status_code=404, detail="Consent grant not found.")
        if user["role"] == ROLE_CANDIDATE and g["candidate_id"] != user["id"]:
            raise HTTPException(status_code=403, detail="Access denied: not your consent grant.")

        conn.execute("UPDATE consent_grants SET status = 'revoked', revoked_at = ? WHERE id = ?", (now, grant_id))
        conn.execute("UPDATE sharing_sessions SET revoked_at = ? WHERE consent_grant_id = ?", (now, grant_id))

    create_notification(
        user_id=g["recipient_id"],
        title="Consent Access Revoked",
        message=f"Candidate revoked consent grant #{grant_id}. Future access is now blocked.",
        category="warning",
    )
    log_audit_event(action="consent_grant_revoked", target_resource="consent_grant", target_id=grant_id, actor_id=user["id"], actor_role=user["role"])
    return {
        "id": grant_id,
        "status": "revoked",
        "warning": "Future access is immediately blocked. Revocation cannot erase information already viewed or copied prior to revocation.",
    }


@router.get("/shares")
def access_shared_compensation_list(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Alias for accessing consented compensation list."""
    return list_consents(user=user)


@router.get("/consents/{grant_id}")
def access_consented_compensation(grant_id: int, request: Request, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """STRICT BACKEND FIELD-LEVEL AUTHORIZATION (including has_other_offer without leaking company/salary)."""
    ip = request.client.host if request.client else "local"
    now = utc_now_iso()

    with get_db() as conn:
        g = conn.execute("SELECT * FROM consent_grants WHERE id = ?", (grant_id,)).fetchone()
        if not g:
            raise HTTPException(status_code=404, detail="Consent grant not found.")

        allowed_fields: list[str] = json.loads(g["allowed_fields_json"] or "[]")
        is_owner = g["candidate_id"] == user["id"]
        is_recipient = g["recipient_id"] == user["id"]
        if not is_recipient and not is_owner:
            conn.execute(
                "INSERT INTO access_events (consent_grant_id, accessor_id, accessor_org_id, fields_accessed_json, purpose, access_result, ip_address, accessed_at) VALUES (?, ?, ?, '[]', ?, 'denied_unauthorized', ?, ?)",
                (grant_id, user["id"], user.get("primary_org_id"), g["purpose"], ip, now),
            )
            log_security_event(event_type="unauthorized_compensation_access", severity="high", user_id=user["id"], ip_address=ip, details={"grant_id": grant_id})
            raise HTTPException(status_code=403, detail="Access denied: you are not authorized to view this candidate's compensation.")

        if is_recipient:
            if user["role"] in (ROLE_HR, ROLE_COMPANY_ADMIN):
                active_org_ids = {m["organization_id"] for m in user.get("organizations", [])}
                if g["recipient_org_id"] not in active_org_ids:
                    conn.execute(
                        "INSERT INTO access_events (consent_grant_id, accessor_id, accessor_org_id, fields_accessed_json, purpose, access_result, ip_address, accessed_at) VALUES (?, ?, ?, '[]', ?, 'denied_org_membership_revoked', ?, ?)",
                        (grant_id, user["id"], user.get("primary_org_id"), g["purpose"], ip, now),
                    )
                    log_security_event(event_type="revoked_member_comp_access_blocked", severity="high", user_id=user["id"], ip_address=ip, details={"grant_id": grant_id})
                    raise HTTPException(status_code=403, detail="Access denied: your organization membership is no longer active.")
            if g["status"] == "revoked" or g["revoked_at"] is not None:
                conn.execute(
                    "INSERT INTO access_events (consent_grant_id, accessor_id, accessor_org_id, fields_accessed_json, purpose, access_result, ip_address, accessed_at) VALUES (?, ?, ?, '[]', ?, 'denied_revoked', ?, ?)",
                    (grant_id, user["id"], user.get("primary_org_id"), g["purpose"], ip, now),
                )
                raise HTTPException(status_code=403, detail="Access denied: candidate has revoked this consent grant.")
            if g["expires_at"] < now:
                conn.execute("UPDATE consent_grants SET status = 'expired' WHERE id = ?", (grant_id,))
                conn.execute(
                    "INSERT INTO access_events (consent_grant_id, accessor_id, accessor_org_id, fields_accessed_json, purpose, access_result, ip_address, accessed_at) VALUES (?, ?, ?, '[]', ?, 'denied_expired', ?, ?)",
                    (grant_id, user["id"], user.get("primary_org_id"), g["purpose"], ip, now),
                )
                raise HTTPException(status_code=403, detail="Access denied: consent grant has expired.")
            if g["max_views"] is not None and g["views_used"] >= g["max_views"]:
                conn.execute("UPDATE consent_grants SET status = 'consumed' WHERE id = ?", (grant_id,))
                conn.execute(
                    "INSERT INTO access_events (consent_grant_id, accessor_id, accessor_org_id, fields_accessed_json, purpose, access_result, ip_address, accessed_at) VALUES (?, ?, ?, '[]', ?, 'denied_consumed', ?, ?)",
                    (grant_id, user["id"], user.get("primary_org_id"), g["purpose"], ip, now),
                )
                raise HTTPException(status_code=403, detail="Access denied: one-time consent grant has already been viewed.")

        offer = conn.execute("SELECT * FROM offers WHERE id = ? AND deleted_at IS NULL", (g["offer_id"],)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Associated offer record no longer exists.")
        session = conn.execute("SELECT watermark_text FROM sharing_sessions WHERE consent_grant_id = ? ORDER BY id DESC LIMIT 1", (grant_id,)).fetchone()
        other_count = conn.execute(
            "SELECT COUNT(*) FROM offers WHERE candidate_id = ? AND organization_id != ? AND overall_status = 'verified' AND deleted_at IS NULL",
            (g["candidate_id"], g["recipient_org_id"]),
        ).fetchone()[0]

        full_map = {
            "has_other_offer": bool(other_count > 0),
            "company_name": offer["company_name"],
            "designation": offer["designation"],
            "base_salary": decrypt_field(offer["base_salary_enc"]),
            "variable_comp": decrypt_field(offer["variable_comp_enc"]),
            "joining_bonus": decrypt_field(offer["joining_bonus_enc"]),
            "annual_ctc": decrypt_field(offer["annual_ctc_enc"]),
            "joining_date": offer["joining_date"],
            "lifecycle_status": offer["lifecycle_status"],
            "overall_status": offer["overall_status"],
        }
        filtered_data = {k: full_map[k] for k in allowed_fields if k in full_map}

        if is_recipient:
            new_views = g["views_used"] + 1
            new_status = "consumed" if (g["max_views"] is not None and new_views >= g["max_views"]) else g["status"]
            conn.execute("UPDATE consent_grants SET views_used = ?, status = ? WHERE id = ?", (new_views, new_status, grant_id))
            conn.execute(
                "INSERT INTO access_events (consent_grant_id, accessor_id, accessor_org_id, fields_accessed_json, purpose, access_result, ip_address, accessed_at) VALUES (?, ?, ?, ?, ?, 'granted', ?, ?)",
                (grant_id, user["id"], user.get("primary_org_id"), json.dumps(list(filtered_data.keys())), g["purpose"], ip, now),
            )

    return {
        "grant_id": grant_id,
        "offer_code": offer["offer_code"] if "company_name" in allowed_fields else f"Grant #{grant_id} (Protected)",
        "purpose": g["purpose"],
        "allowed_fields": allowed_fields,
        "disclosed_data": filtered_data,
        "watermark": session["watermark_text"] if session else f"Confidential — Grant #{grant_id}",
        "expires_at": g["expires_at"],
    }


@router.get("/access-history")
def get_access_history(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Retrieve full immutable audit trail of who accessed which specific candidate compensation fields."""
    with get_db() as conn:
        if user["role"] == ROLE_CANDIDATE:
            rows = conn.execute(
                """
                SELECT ae.*, u.full_name AS accessor_name, u.email AS accessor_email,
                       org.name AS accessor_org_name, o.offer_code
                FROM access_events ae
                JOIN consent_grants cg ON cg.id = ae.consent_grant_id
                JOIN offers o ON o.id = cg.offer_id
                JOIN users u ON u.id = ae.accessor_id
                LEFT JOIN organizations org ON org.id = ae.accessor_org_id
                WHERE cg.candidate_id = ?
                ORDER BY ae.id DESC LIMIT 100
                """,
                (user["id"],),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT ae.*, u.full_name AS accessor_name, u.email AS accessor_email,
                       org.name AS accessor_org_name, o.offer_code
                FROM access_events ae
                JOIN consent_grants cg ON cg.id = ae.consent_grant_id
                JOIN offers o ON o.id = cg.offer_id
                JOIN users u ON u.id = ae.accessor_id
                LEFT JOIN organizations org ON org.id = ae.accessor_org_id
                WHERE ae.accessor_id = ? OR ? = 'super_admin'
                ORDER BY ae.id DESC LIMIT 100
                """,
                (user["id"], user["role"]),
            ).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["fields_accessed"] = json.loads(d.pop("fields_accessed_json", "[]"))
        items.append(d)
    return {"items": items}

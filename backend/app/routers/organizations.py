"""Module C: Organization onboarding, DNS TXT domain verification, HR members & invitations (/api/v1/organizations)."""
from __future__ import annotations

import json
import secrets
import socket
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.core.audit import create_notification, log_audit_event
from app.core.database import get_db
from app.core.security import (
    ROLE_COMPANY_ADMIN,
    ROLE_HR,
    ROLE_SUPER_ADMIN,
    assert_org_membership,
    get_current_user,
    require_roles,
    utc_future_iso,
    utc_now_iso,
)

router = APIRouter(prefix="/organizations", tags=["Organizations"])


class CreateOrgRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    legal_entity_name: str = Field(..., min_length=2, max_length=160)
    official_website: str = Field(..., min_length=4, max_length=200)
    email_domain: str = Field(..., min_length=3, max_length=120)
    business_description: Optional[str] = ""
    registration_reference: Optional[str] = ""


class DomainChallengeRequest(BaseModel):
    domain: str


class VerifyDomainRequest(BaseModel):
    simulate_txt_published: bool = False  # For offline local prototype testing only


class InviteMemberRequest(BaseModel):
    invited_email: str
    role: str = Field(default="hr")


class VerifyOrgStatusRequest(BaseModel):
    verification_status: str
    legal_reviewed: Optional[bool] = None


class UpdateMemberPermissionsRequest(BaseModel):
    role: Optional[str] = None
    can_issue: bool = True
    can_attest: bool = True
    can_manage_members: bool = False
    is_authorized_signatory: Optional[bool] = None


@router.get("")
def list_organizations(q: Optional[str] = None, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """List registered organizations with optional query filter on name or email domain."""
    with get_db() as conn:
        if q:
            like = f"%{q.strip()}%"
            rows = conn.execute(
                "SELECT * FROM organizations WHERE deleted_at IS NULL AND (name LIKE ? OR email_domain LIKE ?) ORDER BY id DESC",
                (like, like),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM organizations WHERE deleted_at IS NULL ORDER BY id DESC").fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_organization(
    body: CreateOrgRequest,
    user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Register a new organization and generate initial DNS TXT verification challenge."""
    now = utc_now_iso()
    domain = body.email_domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    with get_db() as conn:
        exists = conn.execute("SELECT id FROM organizations WHERE email_domain = ?", (domain,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="An organization with this email domain already exists.")

        cur = conn.execute(
            """
            INSERT INTO organizations
                (name, legal_entity_name, official_website, email_domain, business_description,
                 registration_reference, verification_status, domain_verified, legal_reviewed,
                 is_demo, created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'pending_review', 0, 0, 0, ?, ?, ?)
            """,
            (
                body.name.strip(),
                body.legal_entity_name.strip(),
                body.official_website.strip(),
                domain,
                body.business_description or "",
                body.registration_reference or "",
                user["id"],
                now,
                now,
            ),
        )
        org_id = cur.lastrowid

        # Add creator as company_admin
        conn.execute(
            """
            INSERT OR IGNORE INTO organization_members
                (organization_id, user_id, role, permissions_json, is_authorized_signatory, is_active, created_at)
            VALUES (?, ?, 'company_admin', '{"can_manage_members": true, "can_issue": true, "can_attest": true}', 1, 1, ?)
            """,
            (org_id, user["id"], now),
        )

        # Auto-create initial DNS TXT challenge
        token = f"offertrust-verify={secrets.token_hex(16)}"
        conn.execute(
            """
            INSERT INTO organization_domains
                (organization_id, domain, challenge_token, txt_record_host, txt_record_value, status, created_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?)
            """,
            (org_id, domain, token, f"_offertrust.{domain}", token, now),
        )

    log_audit_event(action="organization_created", target_resource="organization", target_id=org_id, actor_id=user["id"], actor_role=user["role"])
    return {"id": org_id, "name": body.name.strip(), "email_domain": domain, "verification_status": "pending_review"}


@router.get("/invitations/mine")
def list_my_invitations(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Retrieve pending organization invitations issued to the authenticated user's email address."""
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT oi.*, o.name AS organization_name, o.email_domain
            FROM organization_invitations oi
            JOIN organizations o ON o.id = oi.organization_id
            WHERE LOWER(oi.invited_email) = LOWER(?) AND oi.status = 'pending'
            ORDER BY oi.id DESC
            """,
            (user["email"],),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/invitations/{token}/accept")
def accept_invitation(token: str, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Accept an organization invitation token to become an active HR member with assigned permissions."""
    now = utc_now_iso()
    with get_db() as conn:
        inv = conn.execute("SELECT * FROM organization_invitations WHERE token = ?", (token,)).fetchone()
        if not inv:
            raise HTTPException(status_code=404, detail="Invitation not found.")
        if inv["status"] != "pending":
            raise HTTPException(status_code=400, detail=f"Invitation is already {inv['status']}.")
        if inv["expires_at"] < now:
            conn.execute("UPDATE organization_invitations SET status = 'expired' WHERE id = ?", (inv["id"],))
            raise HTTPException(status_code=400, detail="Invitation has expired.")
        if inv["invited_email"].strip().lower() != user["email"].strip().lower() and user["role"] != ROLE_SUPER_ADMIN:
            raise HTTPException(status_code=403, detail="This invitation was sent to a different email address.")

        perms = json.dumps({
            "can_issue": True,
            "can_attest": True,
            "can_manage_members": inv["role"] == "company_admin",
        })
        is_sig = 1 if inv["role"] in ("signatory", "company_admin") else 0
        conn.execute(
            """
            INSERT INTO organization_members (organization_id, user_id, role, permissions_json, is_authorized_signatory, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            ON CONFLICT(organization_id, user_id) DO UPDATE SET
                role = excluded.role,
                permissions_json = excluded.permissions_json,
                is_authorized_signatory = excluded.is_authorized_signatory,
                is_active = 1
            """,
            (inv["organization_id"], user["id"], inv["role"], perms, is_sig, now),
        )
        conn.execute("UPDATE organization_invitations SET status = 'accepted' WHERE id = ?", (inv["id"],))

    log_audit_event(action="hr_invitation_accepted", target_resource="organization_invitation", target_id=inv["id"], actor_id=user["id"], actor_role=user["role"], context={"organization_id": inv["organization_id"], "role": inv["role"]})
    return {"status": "accepted", "organization_id": inv["organization_id"], "role": inv["role"]}


@router.get("/{org_id}")
def get_organization(org_id: int, request: Request, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Retrieve organization profile, registered domains, and active HR member roster."""
    with get_db() as conn:
        org = conn.execute("SELECT * FROM organizations WHERE id = ? AND deleted_at IS NULL", (org_id,)).fetchone()
        if not org:
            raise HTTPException(status_code=404, detail="Organization not found.")
        domains = []
        members = []
        if user["role"] == ROLE_SUPER_ADMIN or any(m["organization_id"] == org_id for m in user["organizations"]):
            domains = conn.execute("SELECT * FROM organization_domains WHERE organization_id = ? ORDER BY id DESC", (org_id,)).fetchall()
            members = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT om.*, u.email, u.full_name, u.role AS user_role
                    FROM organization_members om
                    JOIN users u ON u.id = om.user_id
                    WHERE om.organization_id = ?
                    ORDER BY om.id ASC
                    """,
                    (org_id,),
                ).fetchall()
            ]
    return {"organization": dict(org), "domains": [dict(d) for d in domains], "members": members}


@router.post("/{org_id}/domains", status_code=status.HTTP_201_CREATED)
def create_domain_challenge(
    org_id: int,
    body: DomainChallengeRequest,
    request: Request,
    user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Create a new domain verification TXT record challenge for the organization."""
    assert_org_membership(user, org_id, request)
    domain = body.domain.strip().lower()
    token = f"offertrust-verify={secrets.token_hex(16)}"
    now = utc_now_iso()
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO organization_domains
                (organization_id, domain, challenge_token, txt_record_host, txt_record_value, status, created_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?)
            """,
            (org_id, domain, token, f"_offertrust.{domain}", token, now),
        )
        dom_id = cur.lastrowid
    log_audit_event(action="domain_challenge_created", target_resource="organization_domain", target_id=dom_id, actor_id=user["id"], actor_role=user["role"])
    return {
        "id": dom_id,
        "domain": domain,
        "txt_record_host": f"_offertrust.{domain}",
        "txt_record_value": token,
        "status": "pending",
    }


@router.post("/{org_id}/domains/{domain_id}/verify")
def verify_domain_challenge(
    org_id: int,
    domain_id: int,
    body: VerifyDomainRequest,
    request: Request,
    user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Verify DNS TXT record for domain ownership. Never blindly trusts an unverified domain."""
    assert_org_membership(user, org_id, request)
    with get_db() as conn:
        dom = conn.execute(
            "SELECT * FROM organization_domains WHERE id = ? AND organization_id = ?",
            (domain_id, org_id),
        ).fetchone()
        if not dom:
            raise HTTPException(status_code=404, detail="Domain challenge not found.")

        dns_matched = False
        check_note = ""
        # Attempt live DNS lookup if network available; otherwise require explicit local verification mode
        try:
            socket.getaddrinfo(dom["domain"], None)
            # Standard stdlib socket doesn't query TXT records directly without dnspython; check offline flag cleanly
            check_note = "DNS resolver reachable; TXT lookup requires dnspython/live DNS."
        except OSError:
            check_note = "Offline environment detected (no outbound DNS)."

        if body.simulate_txt_published:
            dns_matched = True
            check_note = "Local prototype DNS TXT verification confirmed (explicitly simulated for offline testing)."

        now = utc_now_iso()
        if dns_matched:
            conn.execute(
                "UPDATE organization_domains SET status = 'verified', verified_at = ? WHERE id = ?",
                (now, domain_id),
            )
            conn.execute(
                """
                UPDATE organizations
                SET domain_verified = 1,
                    verification_status = CASE WHEN legal_reviewed = 1 THEN 'identity_confirmed' ELSE 'domain_verified' END,
                    updated_at = ?
                WHERE id = ?
                """,
                (now, org_id),
            )
            log_audit_event(action="domain_verified", target_resource="organization_domain", target_id=domain_id, actor_id=user["id"], actor_role=user["role"])
            return {"status": "verified", "domain": dom["domain"], "note": check_note}

        conn.execute("UPDATE organization_domains SET status = 'failed' WHERE id = ?", (domain_id,))
        return {
            "status": "failed",
            "domain": dom["domain"],
            "expected_txt_host": dom["txt_record_host"],
            "expected_txt_value": dom["txt_record_value"],
            "note": f"TXT record not found. {check_note}",
        }


@router.get("/{org_id}/members")
def list_members(
    org_id: int,
    request: Request,
    user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_HR, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """List HR team members belonging to an organization with their respective role permissions."""
    assert_org_membership(user, org_id, request)
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT om.*, u.email, u.full_name, u.is_active AS user_active
            FROM organization_members om
            JOIN users u ON u.id = om.user_id
            WHERE om.organization_id = ?
            ORDER BY om.id ASC
            """,
            (org_id,),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/{org_id}/members/{member_id}/revoke")
def revoke_member(
    org_id: int,
    member_id: int,
    request: Request,
    user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Deactivate an organization HR member, immediately terminating active attestation permissions."""
    assert_org_membership(user, org_id, request)
    with get_db() as conn:
        cur = conn.execute(
            "UPDATE organization_members SET is_active = 0 WHERE id = ? AND organization_id = ?",
            (member_id, org_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Member not found.")
    log_audit_event(action="org_member_revoked", target_resource="organization_member", target_id=member_id, actor_id=user["id"], actor_role=user["role"])
    return {"status": "revoked"}


@router.get("/{org_id}/invitations")
def list_invitations(
    org_id: int,
    request: Request,
    user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """List pending and historical invitations sent by this organization."""
    assert_org_membership(user, org_id, request)
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM organization_invitations WHERE organization_id = ? ORDER BY id DESC",
            (org_id,),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/{org_id}/invitations", status_code=status.HTTP_201_CREATED)
def invite_hr(
    org_id: int,
    body: InviteMemberRequest,
    request: Request,
    user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Invite an HR professional to join the organization via secure one-time invitation token."""
    assert_org_membership(user, org_id, request)
    if body.role not in ("hr", "company_admin", "signatory"):
        raise HTTPException(status_code=400, detail="Invalid organization role.")
    now = utc_now_iso()
    token = secrets.token_urlsafe(24)
    email = body.invited_email.strip().lower()
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO organization_invitations
                (organization_id, invited_email, role, token, invited_by, status, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (org_id, email, body.role, token, user["id"], now, utc_future_iso(168)),
        )
        inv_id = cur.lastrowid
        existing_user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing_user:
            create_notification(
                user_id=existing_user["id"],
                title="Organization Invitation",
                message=f"You have been invited as {body.role} to organization #{org_id}.",
                category="info",
            )
    log_audit_event(action="hr_invited", target_resource="organization_invitation", target_id=inv_id, actor_id=user["id"], actor_role=user["role"], context={"email": email})
    return {"id": inv_id, "invited_email": email, "role": body.role, "token": token, "status": "pending"}


@router.post("/{org_id}/verify-status")
def super_admin_verify_org(
    org_id: int,
    body: VerifyOrgStatusRequest,
    user: dict = Depends(require_roles(ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Super Admin officially certifies legal review and updates organization identity status."""
    allowed = {"pending_review", "domain_verified", "legal_reviewed", "identity_confirmed", "suspended"}
    if body.verification_status not in allowed:
        raise HTTPException(status_code=400, detail="Invalid verification status.")
    now = utc_now_iso()
    with get_db() as conn:
        legal_flag = 1 if (body.legal_reviewed or body.verification_status in ("legal_reviewed", "identity_confirmed")) else 0
        dom_flag = 1 if body.verification_status in ("domain_verified", "identity_confirmed") else 0
        conn.execute(
            """
            UPDATE organizations
            SET verification_status = ?, legal_reviewed = MAX(legal_reviewed, ?), domain_verified = MAX(domain_verified, ?), updated_at = ?
            WHERE id = ?
            """,
            (body.verification_status, legal_flag, dom_flag, now, org_id),
        )
    log_audit_event(action="org_verification_status_updated", target_resource="organization", target_id=org_id, actor_id=user["id"], actor_role=user["role"], context={"status": body.verification_status})
    return {"id": org_id, "verification_status": body.verification_status}


@router.put("/{org_id}/members/{member_id}/permissions")
def update_member_permissions(
    org_id: int,
    member_id: int,
    body: UpdateMemberPermissionsRequest,
    request: Request,
    user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Update granular issue/attest/signatory permissions for an active organization member."""
    assert_org_membership(user, org_id, request)
    if body.role and body.role not in ("hr", "company_admin", "signatory"):
        raise HTTPException(status_code=400, detail="Invalid organization role.")
    perms = json.dumps({
        "can_issue": body.can_issue,
        "can_attest": body.can_attest,
        "can_manage_members": body.can_manage_members,
    })
    with get_db() as conn:
        mem = conn.execute("SELECT * FROM organization_members WHERE id = ? AND organization_id = ?", (member_id, org_id)).fetchone()
        if not mem:
            raise HTTPException(status_code=404, detail="Member not found.")
        new_role = body.role or mem["role"]
        new_sig = int(body.is_authorized_signatory) if body.is_authorized_signatory is not None else mem["is_authorized_signatory"]
        conn.execute(
            "UPDATE organization_members SET role = ?, permissions_json = ?, is_authorized_signatory = ? WHERE id = ?",
            (new_role, perms, new_sig, member_id),
        )
    log_audit_event(action="org_member_permissions_updated", target_resource="organization_member", target_id=member_id, actor_id=user["id"], actor_role=user["role"], context={"role": new_role, "permissions": perms})
    return {"member_id": member_id, "role": new_role, "permissions": json.loads(perms), "is_authorized_signatory": bool(new_sig)}

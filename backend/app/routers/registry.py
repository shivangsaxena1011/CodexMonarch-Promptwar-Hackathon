"""Module G: Evidence-Backed Recruitment Trust & Risk Registry (/api/v1/registry)."""
from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.audit import log_audit_event
from app.core.cache import get_cached, invalidate_cache, set_cached
from app.core.database import get_db
from app.core.security import (
    ROLE_INVESTIGATOR,
    ROLE_SUPER_ADMIN,
    get_optional_user,
    require_roles,
    utc_now_iso,
)

router = APIRouter(prefix="/registry", tags=["Recruitment Trust & Risk Registry"])


class PublishRegistryBody(BaseModel):
    visibility_status: str = Field(..., description="published_warning, restricted, appealed, dismissed, no_public_label")
    summary: Optional[str] = None


@router.get("")
def list_registry_entries(
    q: Optional[str] = None,
    user: Optional[dict] = Depends(get_optional_user),
) -> dict[str, Any]:
    """
    Visibility rules:
    - Public / Candidate / HR / Company Admin see ONLY 'published_warning' and 'appealed' entries.
    - Investigators & Super Admins can see restricted / private entries for review.
    - Unverified complaints NEVER appear here.
    """
    is_privileged = bool(user and user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN))
    if not is_privileged and not q:
        cached = get_cached("pub_registry_list")
        if cached is not None:
            return cached

    with get_db() as conn:
        clauses = ["1=1"]
        params = []
        if not is_privileged:
            clauses.append("visibility_status IN ('published_warning', 'appealed')")
        if q:
            like = f"%{q.strip()}%"
            clauses.append("(entity_name LIKE ? OR entity_identifier LIKE ? OR summary LIKE ?)")
            params.extend([like, like, like])

        rows = conn.execute(
            f"""
            SELECT re.*, u.full_name AS decision_authority_name, sa.full_name AS approved_by_name
            FROM registry_entries re
            LEFT JOIN users u ON u.id = re.decision_authority_id
            LEFT JOIN users sa ON sa.id = re.approved_by_super_admin_id
            WHERE {' AND '.join(clauses)}
            ORDER BY re.id DESC
            """,
            params,
        ).fetchall()
    res = {
        "items": [dict(r) for r in rows],
        "governance_notice": "Entries require documented evidence, formal investigation findings, and Super Admin publication approval. Unverified complaints are never publicly listed.",
    }
    if not is_privileged and not q:
        set_cached("pub_registry_list", res, ttl_seconds=30)
    return res


@router.get("/{entry_id}")
def get_registry_entry(entry_id: int, user: Optional[dict] = Depends(get_optional_user)) -> dict[str, Any]:
    """Retrieve verified registry record details, associated evidence, and appeal outcomes."""
    is_privileged = bool(user and user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN))
    with get_db() as conn:
        entry = conn.execute("SELECT * FROM registry_entries WHERE id = ?", (entry_id,)).fetchone()
        if not entry:
            raise HTTPException(status_code=404, detail="Registry entry not found.")
        if not is_privileged and entry["visibility_status"] not in ("published_warning", "appealed"):
            raise HTTPException(status_code=403, detail="This registry record is restricted.")
        ev = conn.execute("SELECT * FROM registry_evidence WHERE registry_entry_id = ?", (entry_id,)).fetchall()
        appeals = []
        if entry["investigation_id"]:
            appeals = [dict(a) for a in conn.execute("SELECT id, status, created_at, resolved_at FROM appeals WHERE investigation_id = ?", (entry["investigation_id"],)).fetchall()]
    return {"entry": dict(entry), "evidence_references": [dict(e) for e in ev], "appeal_history": appeals}


@router.get("/{entry_id}/history")
def get_registry_history(entry_id: int, user: Optional[dict] = Depends(get_optional_user)) -> dict[str, Any]:
    """Audit log of status modifications, publication gates, and reviews for this registry record."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, action, actor_role, result, context_json, created_at FROM audit_events WHERE target_resource = 'registry_entry' AND target_id = ? ORDER BY id DESC",
            (str(entry_id),),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/{entry_id}/visibility")
def update_registry_visibility(
    entry_id: int,
    body: PublishRegistryBody,
    user: dict = Depends(require_roles(ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Super Admin approval gate for publishing or retracting Recruitment Trust & Risk Registry entries."""
    allowed = {"private_investigation", "restricted", "no_public_label", "published_warning", "appealed", "dismissed"}
    if body.visibility_status not in allowed:
        raise HTTPException(status_code=400, detail="Invalid visibility status.")
    now = utc_now_iso()
    with get_db() as conn:
        entry = conn.execute("SELECT * FROM registry_entries WHERE id = ?", (entry_id,)).fetchone()
        if not entry:
            raise HTTPException(status_code=404, detail="Registry entry not found.")
        conn.execute(
            """
            UPDATE registry_entries
            SET visibility_status = ?,
                summary = COALESCE(?, summary),
                approved_by_super_admin_id = ?,
                review_date = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (body.visibility_status, body.summary, user["id"], now, now, entry_id),
        )
    invalidate_cache("pub_registry_list")
    log_audit_event(
        action="registry_visibility_updated",
        target_resource="registry_entry",
        target_id=entry_id,
        actor_id=user["id"],
        actor_role=user["role"],
        context={"visibility_status": body.visibility_status},
    )
    return {"id": entry_id, "visibility_status": body.visibility_status, "approved_by": user["full_name"]}

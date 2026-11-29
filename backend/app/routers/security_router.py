"""Module J: Security Centre, Sessions, Users Admin, and Append-Only Audit Logs (/api/v1/security & /api/v1/audit)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.core.audit import log_audit_event
from app.core.database import get_db
from app.core.security import (
    ROLE_COMPANY_ADMIN,
    ROLE_SUPER_ADMIN,
    get_current_user,
    require_roles,
    utc_now_iso,
)

router = APIRouter(tags=["Security & Audit"])


@router.get("/security/events")
def list_security_events(user: dict = Depends(require_roles(ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Retrieve system security events and failed authorization telemetry for Super Admins."""
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT se.*, u.email AS user_email
            FROM security_events se
            LEFT JOIN users u ON u.id = se.user_id
            ORDER BY se.id DESC LIMIT 100
            """
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.get("/security/sessions")
def list_my_sessions(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """List active and historical authenticated sessions for the current user."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, ip_address, user_agent, created_at, expires_at, revoked_at FROM user_sessions WHERE user_id = ? ORDER BY id DESC LIMIT 20",
            (user["id"],),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/security/sessions/{session_id}/revoke")
def revoke_session(session_id: int, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Immediately terminate an active user session."""
    with get_db() as conn:
        cur = conn.execute(
            "UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND user_id = ?",
            (utc_now_iso(), session_id, user["id"]),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Session not found.")
    return {"status": "revoked"}


@router.get("/security/users")
def list_all_users(user: dict = Depends(require_roles(ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Super Admin user management directory listing active status and MFA state."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, email, full_name, role, is_active, mfa_enabled, is_demo, created_at FROM users WHERE deleted_at IS NULL ORDER BY id ASC"
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/security/users/{target_user_id}/toggle")
def toggle_user_active(target_user_id: int, user: dict = Depends(require_roles(ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Toggle a user's active/deactivated state with audit trail logging."""
    if target_user_id == user["id"]:
        raise HTTPException(status_code=400, detail="Cannot deactivate your own Super Admin account.")
    with get_db() as conn:
        row = conn.execute("SELECT is_active FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")
        new_state = 0 if row["is_active"] else 1
        conn.execute("UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?", (new_state, utc_now_iso(), target_user_id))
    log_audit_event(action="user_status_toggled", target_resource="user", target_id=target_user_id, actor_id=user["id"], actor_role=user["role"], context={"is_active": bool(new_state)})
    return {"user_id": target_user_id, "is_active": bool(new_state)}


@router.get("/audit/events")
def list_audit_events(user: dict = Depends(require_roles(ROLE_SUPER_ADMIN, ROLE_COMPANY_ADMIN))) -> dict[str, Any]:
    """List append-only audit trail logs for compliance and administrative oversight."""
    with get_db() as conn:
        if user["role"] == ROLE_SUPER_ADMIN:
            rows = conn.execute(
                """
                SELECT ae.*, u.email AS actor_email
                FROM audit_events ae
                LEFT JOIN users u ON u.id = ae.actor_id
                ORDER BY ae.id DESC LIMIT 120
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT ae.*, u.email AS actor_email
                FROM audit_events ae
                LEFT JOIN users u ON u.id = ae.actor_id
                WHERE ae.actor_id = ?
                ORDER BY ae.id DESC LIMIT 80
                """,
                (user["id"],),
            ).fetchall()
    return {"items": [dict(r) for r in rows]}

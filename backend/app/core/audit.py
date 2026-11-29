"""Append-only audit logging, security event recording, and user notification helpers."""
from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from app.core.database import get_db
from app.core.security import utc_now_iso


def log_audit_event(
    *,
    action: str,
    target_resource: str,
    result: str = "success",
    actor_id: Optional[int] = None,
    actor_role: Optional[str] = None,
    target_id: Optional[str | int] = None,
    context: Optional[dict[str, Any]] = None,
    correlation_id: Optional[str] = None,
) -> str:
    """Append an immutable audit log record and return its correlation ID."""
    corr = correlation_id or str(uuid.uuid4())
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO audit_events
                (actor_id, actor_role, action, target_resource, target_id, result, correlation_id, context_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                actor_id,
                actor_role,
                action,
                target_resource,
                str(target_id) if target_id is not None else None,
                result,
                corr,
                json.dumps(context or {}, default=str),
                utc_now_iso(),
            ),
        )
    return corr


def log_security_event(
    *,
    event_type: str,
    severity: str = "medium",
    user_id: Optional[int] = None,
    ip_address: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
) -> None:
    """Record a security-relevant telemetry event (blocked upload, auth failure, tamper attempt)."""
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO security_events (event_type, severity, user_id, ip_address, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                event_type,
                severity,
                user_id,
                ip_address or "local",
                json.dumps(details or {}, default=str),
                utc_now_iso(),
            ),
        )


def create_notification(
    *,
    user_id: int,
    title: str,
    message: str,
    category: str = "info",
    link_path: Optional[str] = None,
) -> None:
    """Persist an in-app notification for a target user account."""
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO notifications (user_id, title, message, category, link_path, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (user_id, title, message, category, link_path, utc_now_iso()),
        )

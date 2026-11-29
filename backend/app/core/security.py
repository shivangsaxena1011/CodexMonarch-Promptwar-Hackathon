"""Security primitives: memory-hard password hashing, field encryption, sessions, RBAC, college isolation, rate limiting."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, Request, status

from app.core.config import (
    LOGIN_LOCKOUT_MINUTES,
    MAX_LOGIN_ATTEMPTS,
    SESSION_COOKIE_NAME,
    SESSION_TTL_HOURS,
    get_or_create_master_key,
)

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    """Derive a salted scrypt password hash string."""
    salt = os.urandom(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a plaintext password against a stored scrypt hash."""
    try:
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = base64.b64decode(parts[4])
        expected = base64.b64decode(parts[5])
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, OverflowError):
        return False


_fernet_instance: Optional[Fernet] = None


def _get_fernet() -> Fernet:
    global _fernet_instance
    if _fernet_instance is None:
        _fernet_instance = Fernet(get_or_create_master_key())
    return _fernet_instance


def encrypt_field(value: Any) -> Optional[str]:
    """Encrypt an arbitrary JSON-serializable value using Fernet symmetric encryption."""
    if value is None:
        return None
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return _get_fernet().encrypt(raw).decode("utf-8")


def decrypt_field(token: Optional[str]) -> Any:
    """Decrypt a Fernet-encrypted field token, returning None if missing or tampered."""
    if not token:
        return None
    try:
        raw = _get_fernet().decrypt(token.encode("utf-8"))
        return json.loads(raw.decode("utf-8"))
    except (InvalidToken, ValueError, TypeError):
        return None


_rate_buckets: dict[str, list[float]] = defaultdict(list)
_failed_logins: dict[str, list[float]] = defaultdict(list)


def _prune_buckets(store: dict[str, list[float]], cutoff: float) -> None:
    """Bound in-memory throttle map growth by evicting expired keys."""
    if len(store) < 2000:
        return
    stale = [k for k, ts in store.items() if not ts or ts[-1] <= cutoff]
    for k in stale:
        store.pop(k, None)


def check_rate_limit(key: str, max_requests: int = 120, window_seconds: int = 60) -> None:
    """Enforce a sliding-window per-key rate limit and raise HTTP 429 when exceeded."""
    now = time.time()
    cutoff = now - window_seconds
    _prune_buckets(_rate_buckets, cutoff)
    bucket = [t for t in _rate_buckets[key] if t > cutoff]
    if len(bucket) >= max_requests:
        _rate_buckets[key] = bucket
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again shortly.",
        )
    bucket.append(now)
    _rate_buckets[key] = bucket


def check_login_throttle(identifier: str) -> None:
    """Block login attempts temporarily after repeated recent failures for an identifier."""
    now = time.time()
    cutoff = now - (LOGIN_LOCKOUT_MINUTES * 60)
    _prune_buckets(_failed_logins, cutoff)
    attempts = [t for t in _failed_logins[identifier] if t > cutoff]
    _failed_logins[identifier] = attempts
    if len(attempts) >= MAX_LOGIN_ATTEMPTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account temporarily locked due to repeated failed login attempts. Try again in {LOGIN_LOCKOUT_MINUTES} minutes.",
        )


def record_failed_login(identifier: str) -> None:
    """Record a failed login timestamp for sliding-window brute-force throttling."""
    _failed_logins[identifier].append(time.time())


def clear_failed_logins(identifier: str) -> None:
    """Reset the failed-login counter after successful authentication."""
    _failed_logins.pop(identifier, None)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format truncated to seconds."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def utc_future_iso(hours: int = SESSION_TTL_HOURS) -> str:
    """Return a future UTC ISO-8601 timestamp offset by the given hours."""
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).replace(microsecond=0).isoformat()


def generate_token(nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe random token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Return the hexadecimal SHA-256 digest of a bearer or reset token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


ROLE_CANDIDATE = "candidate"
ROLE_HR = "hr"
ROLE_COMPANY_ADMIN = "company_admin"
ROLE_PLACEMENT_COORDINATOR = "placement_coordinator"
ROLE_INVESTIGATOR = "investigator"
ROLE_SUPER_ADMIN = "super_admin"

ALL_ROLES = {
    ROLE_CANDIDATE,
    ROLE_HR,
    ROLE_COMPANY_ADMIN,
    ROLE_PLACEMENT_COORDINATOR,
    ROLE_INVESTIGATOR,
    ROLE_SUPER_ADMIN,
}


def get_current_user(request: Request) -> dict[str, Any]:
    """Authenticate incoming HTTP request via HttpOnly session cookie or Authorization Bearer token."""
    from app.core.database import get_db

    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:].strip()

    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    token_hash = hash_token(raw_token)
    with get_db() as conn:
        row = conn.execute(
            """
            SELECT s.id AS session_id, s.expires_at, s.revoked_at,
                   u.id, u.email, u.full_name, u.role, u.is_active, u.mfa_enabled
            FROM user_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()

        if not row or row["revoked_at"] is not None or not row["is_active"]:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked session.")

        if row["expires_at"] < utc_now_iso():
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired. Please log in again.")

        memberships = conn.execute(
            """
            SELECT om.organization_id, om.role AS org_role, om.permissions_json, om.is_active,
                   o.name AS org_name, o.verification_status
            FROM organization_members om
            JOIN organizations o ON o.id = om.organization_id
            WHERE om.user_id = ? AND om.is_active = 1
            """,
            (row["id"],),
        ).fetchall()

        inst_memberships = conn.execute(
            """
            SELECT im.institution_id, im.member_role, im.branch, im.graduation_year, im.comp_visibility_consent,
                   i.name AS institution_name, i.code AS institution_code, i.allow_comp_analytics
            FROM institution_members im
            JOIN institutions i ON i.id = im.institution_id
            WHERE im.user_id = ? AND im.is_active = 1
            """,
            (row["id"],),
        ).fetchall()

    org_list = [dict(m) for m in memberships]
    inst_list = [dict(im) for im in inst_memberships]
    return {
        "id": row["id"],
        "email": row["email"],
        "full_name": row["full_name"],
        "role": row["role"],
        "session_id": row["session_id"],
        "mfa_enabled": bool(row["mfa_enabled"]),
        "organizations": org_list,
        "primary_org_id": org_list[0]["organization_id"] if org_list else None,
        "institutions": inst_list,
        "primary_institution_id": inst_list[0]["institution_id"] if inst_list else None,
    }


def get_optional_user(request: Request) -> Optional[dict[str, Any]]:
    """Optionally authenticate user from session; returns None if unauthenticated."""
    try:
        return get_current_user(request)
    except HTTPException:
        return None


def require_roles(*allowed_roles: str) -> Any:
    """Enforce endpoint role-based access control, logging security audit anomalies on forbidden calls."""
    def _checker(request: Request, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if user["role"] not in allowed_roles:
            from app.core.audit import log_security_event
            log_security_event(
                event_type="unauthorized_role_access",
                severity="high",
                user_id=user["id"],
                ip_address=request.client.host if request.client else "unknown",
                details={
                    "user_role": user["role"],
                    "required_roles": list(allowed_roles),
                    "path": str(request.url.path),
                    "method": request.method,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this resource.",
            )
        return user

    return _checker


def assert_org_membership(user: dict[str, Any], organization_id: int, request: Optional[Request] = None) -> None:
    """Verify that the user is an active member of the designated organization or super admin."""
    if user["role"] == ROLE_SUPER_ADMIN:
        return
    org_ids = {m["organization_id"] for m in user.get("organizations", [])}
    if organization_id not in org_ids:
        from app.core.audit import log_security_event
        log_security_event(
            event_type="cross_organization_access_denied",
            severity="high",
            user_id=user["id"],
            ip_address=request.client.host if request and request.client else "unknown",
            details={"target_org_id": organization_id, "user_org_ids": list(org_ids)},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: you do not belong to this organization.",
        )


def assert_institution_membership(user: dict[str, Any], institution_id: int, request: Optional[Request] = None) -> None:
    """Enforce strict college-level data isolation for Placement Coordinators."""
    if user["role"] == ROLE_SUPER_ADMIN:
        return
    inst_ids = {m["institution_id"] for m in user.get("institutions", [])}
    if institution_id not in inst_ids:
        from app.core.audit import log_security_event
        log_security_event(
            event_type="cross_institution_access_denied",
            severity="high",
            user_id=user["id"],
            ip_address=request.client.host if request and request.client else "unknown",
            details={"target_institution_id": institution_id, "user_institution_ids": list(inst_ids)},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: college-level isolation blocks access to another institution's placement records.",
        )

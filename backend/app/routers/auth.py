"""Authentication, session management, user profile, and notifications router (/api/v1/auth)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.core.audit import log_audit_event, log_security_event
from app.core.config import APP_ENV, SESSION_COOKIE_NAME, SESSION_TTL_HOURS
from app.core.database import get_db
from app.core.security import (
    ALL_ROLES,
    ROLE_CANDIDATE,
    ROLE_INVESTIGATOR,
    ROLE_PLACEMENT_COORDINATOR,
    ROLE_SUPER_ADMIN,
    check_login_throttle,
    check_rate_limit,
    clear_failed_logins,
    generate_token,
    get_current_user,
    hash_password,
    hash_token,
    record_failed_login,
    utc_future_iso,
    utc_now_iso,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=120)
    role: str = Field(default=ROLE_CANDIDATE)
    organization_id: Optional[int] = None
    institution_id: Optional[int] = None


class LoginRequest(BaseModel):
    email: str
    password: str


class PasswordResetRequestInit(BaseModel):
    email: str


class PasswordResetRequest(BaseModel):
    email: str
    reset_token: str = Field(..., min_length=16, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=128)


class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    phone: Optional[str] = None
    location: Optional[str] = None
    headline: Optional[str] = None
    years_experience: Optional[float] = None
    current_designation: Optional[str] = None
    linkedin_url: Optional[str] = None


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, response: Response) -> dict[str, Any]:
    """Register a new candidate, HR, or placement account with scrypt password hashing and session token."""
    ip = request.client.host if request.client else "local"
    check_rate_limit(f"register:{ip}", max_requests=40, window_seconds=60)

    email = body.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Valid email address is required.")

    role = body.role.strip().lower()
    if role not in ALL_ROLES or role in (ROLE_SUPER_ADMIN, ROLE_INVESTIGATOR):
        raise HTTPException(status_code=403, detail="Invalid registration role. Privileged roles cannot self-register.")

    now = utc_now_iso()
    pw_hash = hash_password(body.password)

    with get_db() as conn:
        exists = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="An account with this email already exists.")

        cur = conn.execute(
            "INSERT INTO users (email, password_hash, full_name, role, is_active, mfa_enabled, is_demo, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 0, 0, ?, ?)",
            (email, pw_hash, body.full_name.strip(), role, now, now),
        )
        user_id = cur.lastrowid
        conn.execute("INSERT INTO user_profiles (user_id, updated_at) VALUES (?, ?)", (user_id, now))

        if role in ("hr", "company_admin") and body.organization_id:
            org = conn.execute("SELECT id FROM organizations WHERE id = ?", (body.organization_id,)).fetchone()
            if org:
                conn.execute(
                    "INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, permissions_json, is_active, created_at) VALUES (?, ?, ?, '{\"can_issue\": true, \"can_attest\": true}', 1, ?)",
                    (body.organization_id, user_id, role, now),
                )

        if role == ROLE_PLACEMENT_COORDINATOR and body.institution_id:
            inst = conn.execute("SELECT id FROM institutions WHERE id = ?", (body.institution_id,)).fetchone()
            if inst:
                conn.execute(
                    "INSERT OR IGNORE INTO institution_members (institution_id, user_id, member_role, is_active, created_at) VALUES (?, ?, 'placement_coordinator', 1, ?)",
                    (body.institution_id, user_id, now),
                )

        raw_token = generate_token(32)
        conn.execute(
            "INSERT INTO user_sessions (user_id, token_hash, ip_address, user_agent, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, hash_token(raw_token), ip, request.headers.get("user-agent", "")[:200], now, utc_future_iso()),
        )

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=(APP_ENV == "production"),
        max_age=SESSION_TTL_HOURS * 3600,
    )
    log_audit_event(action="user_registered", target_resource="user", target_id=user_id, actor_id=user_id, actor_role=role)
    return {"id": user_id, "email": email, "full_name": body.full_name.strip(), "role": role, "token": raw_token}


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    """Authenticate user credentials with brute-force throttling, setting HttpOnly session cookie."""
    ip = request.client.host if request.client else "local"
    email = body.email.strip().lower()
    throttle_key = f"{email}:{ip}"
    check_login_throttle(throttle_key)

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ? AND deleted_at IS NULL", (email,)).fetchone()
        if not user or not verify_password(body.password, user["password_hash"]):
            record_failed_login(throttle_key)
            log_security_event(event_type="failed_login", severity="medium", user_id=user["id"] if user else None, ip_address=ip, details={"email": email})
            raise HTTPException(status_code=401, detail="Invalid email or password.")

        if not user["is_active"]:
            raise HTTPException(status_code=403, detail="Account is deactivated.")

        clear_failed_logins(throttle_key)
        raw_token = generate_token(32)
        now = utc_now_iso()
        conn.execute(
            "INSERT INTO user_sessions (user_id, token_hash, ip_address, user_agent, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user["id"], hash_token(raw_token), ip, request.headers.get("user-agent", "")[:200], now, utc_future_iso()),
        )
        memberships = conn.execute(
            "SELECT om.organization_id, om.role AS org_role, o.name AS org_name, o.verification_status FROM organization_members om JOIN organizations o ON o.id = om.organization_id WHERE om.user_id = ? AND om.is_active = 1",
            (user["id"],),
        ).fetchall()
        insts = conn.execute(
            "SELECT im.institution_id, im.member_role, i.name AS institution_name FROM institution_members im JOIN institutions i ON i.id = im.institution_id WHERE im.user_id = ? AND im.is_active = 1",
            (user["id"],),
        ).fetchall()

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=(APP_ENV == "production"),
        max_age=SESSION_TTL_HOURS * 3600,
    )
    log_audit_event(action="user_login", target_resource="session", actor_id=user["id"], actor_role=user["role"])
    return {
        "user": {
            "id": user["id"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "mfa_enabled": bool(user["mfa_enabled"]),
            "organizations": [dict(m) for m in memberships],
            "institutions": [dict(i) for i in insts],
        },
        "token": raw_token,
    }


@router.post("/logout")
def logout(response: Response, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Invalidate current active session and clear client-side session cookie."""
    with get_db() as conn:
        conn.execute("UPDATE user_sessions SET revoked_at = ? WHERE id = ?", (utc_now_iso(), user["session_id"]))
    response.delete_cookie(SESSION_COOKIE_NAME)
    log_audit_event(action="user_logout", target_resource="session", target_id=user["session_id"], actor_id=user["id"], actor_role=user["role"])
    return {"status": "logged_out"}


@router.get("/me")
def me(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Return profile details, active organizational roles, and unread notification counts."""
    with get_db() as conn:
        profile = conn.execute("SELECT * FROM user_profiles WHERE user_id = ?", (user["id"],)).fetchone()
        unread = conn.execute("SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND is_read = 0", (user["id"],)).fetchone()["c"]
    return {**user, "profile": dict(profile) if profile else {}, "unread_notifications": unread}


@router.put("/profile")
def update_profile(body: ProfileUpdateRequest, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Update profile metadata (phone, location, headline, experience, LinkedIn)."""
    now = utc_now_iso()
    with get_db() as conn:
        if body.full_name:
            conn.execute("UPDATE users SET full_name = ?, updated_at = ? WHERE id = ?", (body.full_name.strip(), now, user["id"]))
        conn.execute(
            """
            INSERT INTO user_profiles (user_id, phone, location, headline, years_experience, current_designation, linkedin_url, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                phone = COALESCE(excluded.phone, user_profiles.phone),
                location = COALESCE(excluded.location, user_profiles.location),
                headline = COALESCE(excluded.headline, user_profiles.headline),
                years_experience = COALESCE(excluded.years_experience, user_profiles.years_experience),
                current_designation = COALESCE(excluded.current_designation, user_profiles.current_designation),
                linkedin_url = COALESCE(excluded.linkedin_url, user_profiles.linkedin_url),
                updated_at = excluded.updated_at
            """,
            (user["id"], body.phone, body.location, body.headline, body.years_experience, body.current_designation, body.linkedin_url, now),
        )
    log_audit_event(action="profile_updated", target_resource="user_profile", target_id=user["id"], actor_id=user["id"], actor_role=user["role"])
    return {"status": "updated"}


@router.post("/password-reset/request")
def request_password_reset(body: PasswordResetRequestInit, request: Request) -> dict[str, Any]:
    """Issue a random, time-limited (15m), single-use password reset token."""
    ip = request.client.host if request.client else "local"
    check_rate_limit(f"pwreset_req:{ip}", max_requests=10, window_seconds=60)
    email = body.email.strip().lower()
    raw_token = None
    with get_db() as conn:
        u = conn.execute("SELECT id, is_active FROM users WHERE email = ? AND deleted_at IS NULL", (email,)).fetchone()
        if u and u["is_active"]:
            raw_token = generate_token(32)
            now = utc_now_iso()
            expires = (datetime.now(timezone.utc) + timedelta(minutes=15)).replace(microsecond=0).isoformat()
            conn.execute(
                "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (u["id"], hash_token(raw_token), expires, now),
            )
            log_security_event(event_type="password_reset_requested", severity="info", user_id=u["id"], ip_address=ip)
    resp: dict[str, str] = {"status": "if_account_exists_reset_token_issued"}
    if raw_token and APP_ENV == "development":
        resp["dev_reset_token"] = raw_token
    return resp


@router.post("/password-reset")
def password_reset(body: PasswordResetRequest, request: Request) -> dict[str, Any]:
    """Complete password reset using a valid, unexpired, single-use reset token."""
    ip = request.client.host if request.client else "local"
    check_rate_limit(f"pwreset:{ip}", max_requests=10, window_seconds=60)
    email = body.email.strip().lower()
    tok_hash = hash_token(body.reset_token.strip())
    now = utc_now_iso()
    with get_db() as conn:
        u = conn.execute("SELECT id, role FROM users WHERE email = ? AND deleted_at IS NULL", (email,)).fetchone()
        tok = conn.execute(
            "SELECT * FROM password_reset_tokens WHERE token_hash = ? AND user_id = ?",
            (tok_hash, u["id"] if u else -1),
        ).fetchone()
        if not u or not tok or tok["used_at"] is not None or tok["expires_at"] < now:
            log_security_event(event_type="invalid_password_reset_attempt", severity="medium", user_id=u["id"] if u else None, ip_address=ip)
            raise HTTPException(status_code=400, detail="Invalid or expired password reset token.")

        conn.execute("UPDATE password_reset_tokens SET used_at = ? WHERE id = ?", (now, tok["id"]))
        conn.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", (hash_password(body.new_password), now, u["id"]))
        conn.execute("UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (now, u["id"]))
    log_security_event(event_type="password_reset_completed", severity="info", user_id=u["id"], ip_address=ip)
    return {"status": "password_reset_completed"}


@router.get("/notifications")
def list_notifications(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Fetch recent notifications for the authenticated user."""
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 60", (user["id"],)).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/notifications/{notif_id}/read")
def mark_notification_read(notif_id: int, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Mark a single targeted notification as read."""
    with get_db() as conn:
        conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?", (notif_id, user["id"]))
    return {"status": "read"}


@router.post("/notifications/read-all")
def mark_all_notifications_read(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Mark all unread notifications for the user as read."""
    with get_db() as conn:
        conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (user["id"],))
    return {"status": "all_read"}

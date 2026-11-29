"""Module I + PromptWars Req 6: Transparency & Placement Analytics, Verified Salary Intelligence (/api/v1/analytics)."""
from __future__ import annotations

import re
import statistics
from collections import Counter, defaultdict
from typing import Any

from fastapi import APIRouter, Depends

from app.core.cache import get_cached, set_cached
from app.core.config import MIN_SALARY_COHORT_SIZE
from app.core.database import get_db
from app.core.security import (
    ROLE_COMPANY_ADMIN,
    ROLE_HR,
    ROLE_PLACEMENT_COORDINATOR,
    ROLE_SUPER_ADMIN,
    decrypt_field,
    get_current_user,
    require_roles,
)

router = APIRouter(prefix="/analytics", tags=["Analytics, Transparency & Salary Intelligence"])


def _to_number(val: Any) -> float | None:
    if val is None:
        return None
    s = re.sub(r"[^\d.]", "", str(val).replace(",", ""))
    if not s:
        return None
    try:
        n = float(s)
        return n if n > 0 else None
    except ValueError:
        return None


def _comp_bucket(ctc: float) -> str:
    if ctc < 1_000_000:
        return "< ₹10 LPA"
    if ctc < 2_000_000:
        return "₹10–20 LPA"
    if ctc < 3_000_000:
        return "₹20–30 LPA"
    return "₹30+ LPA"


@router.get("/transparency")
def transparency_dashboard(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """
    Dedicated Transparency & Placement Analytics Dashboard tailored by role
    (Candidate, HR, Company Admin, Placement Coordinator, Super Admin).
    Never exposes individual compensation; suppresses small cohorts; labels synthetic demo data.
    """
    with get_db() as conn:
        clauses = ["deleted_at IS NULL"]
        params: list[Any] = []
        scope_label = "Platform-Wide Anonymized View"

        if user["role"] in (ROLE_HR, ROLE_COMPANY_ADMIN):
            org_ids = [m["organization_id"] for m in user.get("organizations", [])]
            if org_ids:
                clauses.append(f"organization_id IN ({','.join('?' for _ in org_ids)})")
                params.extend(org_ids)
                scope_label = "Organization Scoped Analytics"
        elif user["role"] == ROLE_PLACEMENT_COORDINATOR:
            inst_id = user.get("primary_institution_id")
            if inst_id:
                s_rows = conn.execute(
                    "SELECT user_id FROM institution_members WHERE institution_id = ? AND member_role = 'student' AND is_active = 1",
                    (inst_id,),
                ).fetchall()
                s_ids = [s["user_id"] for s in s_rows]
                if s_ids:
                    clauses.append(f"candidate_id IN ({','.join('?' for _ in s_ids)})")
                    params.extend(s_ids)
                else:
                    clauses.append("1=0")
                scope_label = "Institution Scoped Placement Analytics"

        rows = conn.execute(
            f"SELECT company_name, designation, overall_status, lifecycle_status, annual_ctc_enc, issue_date, is_demo FROM offers WHERE {' AND '.join(clauses)}",
            params,
        ).fetchall()

    verified = [r for r in rows if r["overall_status"] == "verified"]
    pending = [r for r in rows if r["overall_status"] in ("pending_issuer_verification", "pending_verification", "processing")]
    has_demo = any(r["is_demo"] for r in rows)

    by_company = Counter(r["company_name"] for r in verified)
    by_desig = Counter(r["designation"] for r in verified)
    lifecycle = Counter(r["lifecycle_status"] for r in rows)
    by_month = Counter((r["issue_date"] or "2026-11")[:7] for r in verified)

    bucket_counts = Counter()
    for r in verified:
        n = _to_number(decrypt_field(r["annual_ctc_enc"]))
        if n:
            bucket_counts[_comp_bucket(n)] += 1

    # Suppress compensation buckets smaller than MIN_SALARY_COHORT_SIZE unless Super Admin
    comp_ranges = []
    suppressed_buckets = 0
    for b, cnt in bucket_counts.items():
        if cnt < MIN_SALARY_COHORT_SIZE and user["role"] != ROLE_SUPER_ADMIN:
            suppressed_buckets += 1
            continue
        comp_ranges.append({"range": b, "count": cnt})

    return {
        "role_view": user["role"],
        "scope": scope_label,
        "synthetic_demo_notice": "SYNTHETIC DEMO DATA — Computed from clearly labelled fictional demo offers." if has_demo else "Live anonymized metrics.",
        "total_verified_offers": len(verified),
        "pending_verification_requests": len(pending),
        "accepted_offers": lifecycle.get("accepted", 0),
        "declined_offers": lifecycle.get("declined", 0),
        "withdrawn_offers": lifecycle.get("withdrawn", 0),
        "joined_candidates": lifecycle.get("joined", 0),
        "offered_open": lifecycle.get("offered", 0),
        "offers_by_company": [{"company": k, "count": v} for k, v in by_company.most_common(12)],
        "offers_by_designation": [{"designation": k, "count": v} for k, v in by_desig.most_common(12)],
        "offers_by_compensation_range": comp_ranges,
        "suppressed_comp_buckets": suppressed_buckets,
        "placement_trends_over_time": [{"month": m, "verified_offers": c} for m, c in sorted(by_month.items())],
    }


@router.get("/candidate")
def candidate_analytics(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Return scoped offer, credential, consent, and fraud report counters for the authenticated candidate."""
    with get_db() as conn:
        offers = conn.execute(
            "SELECT overall_status, lifecycle_status FROM offers WHERE (candidate_id = ? OR created_by = ?) AND deleted_at IS NULL",
            (user["id"], user["id"]),
        ).fetchall()
        consents = conn.execute("SELECT status FROM consent_grants WHERE candidate_id = ?", (user["id"],)).fetchall()
        reports = conn.execute("SELECT status FROM fraud_reports WHERE reporter_id = ?", (user["id"],)).fetchall()
        creds = conn.execute(
            "SELECT cs.status FROM credentials c JOIN credential_status cs ON cs.credential_id = c.id JOIN offers o ON o.id = c.offer_id WHERE o.candidate_id = ? OR o.created_by = ?",
            (user["id"], user["id"]),
        ).fetchall()

    return {
        "total_offers": len(offers),
        "verified_offers": sum(1 for o in offers if o["overall_status"] == "verified"),
        "accepted_offers": sum(1 for o in offers if o["lifecycle_status"] == "accepted"),
        "pending_offers": sum(1 for o in offers if o["overall_status"] == "pending_issuer_verification"),
        "suspicious_offers": sum(1 for o in offers if o["overall_status"] == "suspicious_review_required"),
        "active_credentials": sum(1 for c in creds if c["status"] == "active"),
        "active_consents": sum(1 for c in consents if c["status"] == "active"),
        "submitted_reports": len(reports),
    }


@router.get("/hr")
def hr_analytics(user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Return organization-scoped offer and attestation metrics for HR and Company Admins."""
    org_ids = [m["organization_id"] for m in user["organizations"]]
    with get_db() as conn:
        if user["role"] == ROLE_SUPER_ADMIN or not org_ids:
            offers = conn.execute("SELECT overall_status, source_type FROM offers WHERE deleted_at IS NULL").fetchall()
            atts = conn.execute("SELECT status FROM issuer_attestations").fetchall()
        else:
            ph = ",".join("?" for _ in org_ids)
            offers = conn.execute(f"SELECT overall_status, source_type FROM offers WHERE organization_id IN ({ph}) AND deleted_at IS NULL", org_ids).fetchall()
            atts = conn.execute(f"SELECT status FROM issuer_attestations WHERE organization_id IN ({ph})", org_ids).fetchall()

    return {
        "total_org_offers": len(offers),
        "verified_offers": sum(1 for o in offers if o["overall_status"] == "verified"),
        "hr_issued_offers": sum(1 for o in offers if o["source_type"] == "hr_issued"),
        "pending_attestations": sum(1 for a in atts if a["status"] == "pending"),
        "confirmed_attestations": sum(1 for a in atts if a["status"] == "confirmed"),
        "rejected_attestations": sum(1 for a in atts if a["status"] == "rejected"),
    }


@router.get("/company")
def company_analytics(user: dict = Depends(require_roles(ROLE_COMPANY_ADMIN, ROLE_HR, ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Alias for company-level analytics reusing scoped HR analytics."""
    return hr_analytics(user=user)


def _summarize_salary_groups(groups: dict[str, list[dict[str, float]]]) -> tuple[list[dict[str, Any]], int]:
    """Aggregate median/average compensation while suppressing cohorts below MIN_SALARY_COHORT_SIZE."""
    out = []
    suppressed = 0
    for label, recs in groups.items():
        if len(recs) < MIN_SALARY_COHORT_SIZE:
            suppressed += 1
            continue
        ctcs = [x["ctc"] for x in recs]
        bases = [x["base"] for x in recs]
        vars_ = [x["variable"] for x in recs]
        bonuses = [x["bonus"] for x in recs]
        out.append({
            "group": label,
            "cohort_size": len(recs),
            "median_ctc": round(statistics.median(ctcs)),
            "average_ctc": round(statistics.mean(ctcs)),
            "average_base": round(statistics.mean(bases)),
            "average_variable": round(statistics.mean(vars_)),
            "average_joining_bonus": round(statistics.mean(bonuses)),
        })
    return sorted(out, key=lambda x: x["median_ctc"], reverse=True), suppressed


@router.get("/salary")
def salary_intelligence(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Return privacy-protected median/average compensation benchmarks grouped by role and experience."""
    cached = get_cached("analytics:salary_intelligence")
    if cached is not None:
        return cached

    with get_db() as conn:
        rows = conn.execute(
            "SELECT designation, experience_band, company_name, annual_ctc_enc, base_salary_enc, variable_comp_enc, joining_bonus_enc, issue_date, is_demo FROM offers WHERE overall_status = 'verified' AND deleted_at IS NULL"
        ).fetchall()

    by_designation: dict[str, list[dict[str, float]]] = defaultdict(list)
    by_experience: dict[str, list[dict[str, float]]] = defaultdict(list)
    has_demo = False

    for r in rows:
        if r["is_demo"]:
            has_demo = True
        ctc = _to_number(decrypt_field(r["annual_ctc_enc"]))
        base = _to_number(decrypt_field(r["base_salary_enc"])) or (ctc * 0.8 if ctc else None)
        var = _to_number(decrypt_field(r["variable_comp_enc"])) or 0.0
        bonus = _to_number(decrypt_field(r["joining_bonus_enc"])) or 0.0
        if not ctc:
            continue
        rec = {"ctc": ctc, "base": base or 0.0, "variable": var, "bonus": bonus}
        by_designation[r["designation"]].append(rec)
        by_experience[r["experience_band"] or "Mid (3-5 yrs)"].append(rec)

    desig_stats, desig_suppressed = _summarize_salary_groups(by_designation)
    exp_stats, exp_suppressed = _summarize_salary_groups(by_experience)

    res = {
        "synthetic_demo_notice": "SYNTHETIC DEMO DATA — These benchmarks are computed from clearly labelled synthetic verified demo offers and do not represent real market salary surveys." if has_demo else "Verified anonymized benchmarks.",
        "min_cohort_size": MIN_SALARY_COHORT_SIZE,
        "by_designation": desig_stats,
        "suppressed_designation_groups": desig_suppressed,
        "by_experience": exp_stats,
        "suppressed_experience_groups": exp_suppressed,
    }
    set_cached("analytics:salary_intelligence", res, ttl_seconds=30)
    return res


@router.get("/platform")
def platform_overview(user: dict = Depends(require_roles(ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Return platform-wide administrative metrics in a single consolidated SQL aggregate query."""
    cached = get_cached("analytics:platform_overview")
    if cached is not None:
        return cached

    with get_db() as conn:
        row = conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM users WHERE deleted_at IS NULL) AS total_users,
                (SELECT COUNT(*) FROM organizations WHERE deleted_at IS NULL) AS total_organizations,
                (SELECT COUNT(*) FROM organizations WHERE verification_status = 'identity_confirmed') AS verified_organizations,
                (SELECT COUNT(*) FROM offers WHERE deleted_at IS NULL) AS total_offers,
                (SELECT COUNT(*) FROM offers WHERE overall_status = 'verified') AS verified_offers,
                (SELECT COUNT(*) FROM credential_status WHERE status = 'active') AS active_credentials,
                (SELECT COUNT(*) FROM investigations WHERE status NOT IN ('closed','dismissed','substantiated','unsubstantiated')) AS open_investigations,
                (SELECT COUNT(*) FROM registry_entries WHERE visibility_status = 'published_warning') AS published_registry_entries,
                (SELECT COUNT(*) FROM security_events) AS security_events_total,
                (SELECT COUNT(*) FROM audit_events) AS audit_events_total
            """
        ).fetchone()
    res = dict(row)
    set_cached("analytics:platform_overview", res, ttl_seconds=15)
    return res

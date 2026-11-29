"""Placement Coordinator Portal Router (/api/v1/placement) with strict college-level data isolation."""
from __future__ import annotations

import csv
import io
import re
import statistics
from collections import Counter, defaultdict
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from app.core.audit import log_audit_event
from app.core.config import MIN_SALARY_COHORT_SIZE
from app.core.database import get_db
from app.core.security import (
    ROLE_CANDIDATE,
    ROLE_PLACEMENT_COORDINATOR,
    ROLE_SUPER_ADMIN,
    assert_institution_membership,
    decrypt_field,
    get_current_user,
    require_roles,
)

router = APIRouter(prefix="/placement", tags=["Placement Coordinator"])


def _parse_num(val: Any) -> Optional[float]:
    if val is None:
        return None
    s = re.sub(r"[^\d.]", "", str(val).replace(",", ""))
    try:
        n = float(s)
        return n if n > 0 else None
    except ValueError:
        return None


def _resolve_inst_id(user: dict, institution_id: Optional[int], request: Request) -> int:
    target = institution_id or user.get("primary_institution_id")
    if not target:
        raise HTTPException(status_code=400, detail="No institution associated with your coordinator account.")
    assert_institution_membership(user, target, request)
    return target


@router.get("/institutions")
def list_institutions(user: dict = Depends(require_roles(ROLE_PLACEMENT_COORDINATOR, ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """List educational institutions accessible to the authenticated placement coordinator."""
    with get_db() as conn:
        if user["role"] == ROLE_SUPER_ADMIN:
            rows = conn.execute("SELECT * FROM institutions ORDER BY id ASC").fetchall()
        else:
            ids = [i["institution_id"] for i in user.get("institutions", [])]
            if not ids:
                return {"items": []}
            ph = ",".join("?" for _ in ids)
            rows = conn.execute(f"SELECT * FROM institutions WHERE id IN ({ph}) ORDER BY id ASC", ids).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.get("/overview")
def placement_overview(
    request: Request,
    institution_id: Optional[int] = None,
    user: dict = Depends(require_roles(ROLE_PLACEMENT_COORDINATOR, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """College-isolated placement dashboard statistics (never exposes raw offer PDFs or individual unauthorized salaries)."""
    inst_id = _resolve_inst_id(user, institution_id, request)
    with get_db() as conn:
        inst = conn.execute("SELECT * FROM institutions WHERE id = ?", (inst_id,)).fetchone()
        if not inst:
            raise HTTPException(status_code=404, detail="Institution not found.")

        students = conn.execute(
            "SELECT user_id, branch, graduation_year, comp_visibility_consent FROM institution_members WHERE institution_id = ? AND member_role = 'student' AND is_active = 1",
            (inst_id,),
        ).fetchall()
        student_ids = [s["user_id"] for s in students]
        if not student_ids:
            return {
                "institution": dict(inst),
                "total_students": 0,
                "placed_students": 0,
                "verified_offers": 0,
                "pending_verifications": 0,
                "lifecycle_breakdown": {},
                "company_stats": [],
                "designation_compensation_trends": [],
                "fraud_alerts": [],
            }

        ph = ",".join("?" for _ in student_ids)
        offers = conn.execute(
            f"""
            SELECT o.id, o.candidate_id, o.company_name, o.designation, o.overall_status, o.lifecycle_status,
                   o.annual_ctc_enc, o.issue_date, o.is_demo
            FROM offers o
            WHERE o.candidate_id IN ({ph}) AND o.deleted_at IS NULL
            """,
            student_ids,
        ).fetchall()

        alerts = conn.execute(
            """
            SELECT entry_uid, entity_type, entity_name, entity_identifier, visibility_status, summary, review_date
            FROM registry_entries
            WHERE visibility_status IN ('published_warning', 'appealed')
            ORDER BY id DESC LIMIT 15
            """
        ).fetchall()

    verified_offers = [o for o in offers if o["overall_status"] == "verified"]
    pending_verif = [o for o in offers if o["overall_status"] in ("pending_issuer_verification", "pending_verification", "processing")]
    placed_student_ids = {o["candidate_id"] for o in verified_offers if o["lifecycle_status"] in ("offered", "accepted", "joined")}

    lifecycle_counts = Counter(o["lifecycle_status"] for o in offers)
    company_counts = Counter(o["company_name"] for o in verified_offers)
    role_counts = Counter(o["designation"] for o in verified_offers)
    verification_alerts = [
        {
            "offer_id": o["id"],
            "company_name": o["company_name"],
            "designation": o["designation"],
            "status": o["overall_status"],
            "issue_date": o["issue_date"],
        }
        for o in offers
        if o["overall_status"] in ("suspicious_review_required", "rejected", "revoked")
    ]

    # Cohort-protected designation compensation trends
    by_desig: dict[str, list[float]] = defaultdict(list)
    if inst["allow_comp_analytics"]:
        for o in verified_offers:
            ctc = _parse_num(decrypt_field(o["annual_ctc_enc"]))
            if ctc:
                by_desig[o["designation"]].append(ctc)

    desig_trends = []
    suppressed_groups = 0
    for desig, vals in by_desig.items():
        if len(vals) < MIN_SALARY_COHORT_SIZE:
            suppressed_groups += 1
            continue
        desig_trends.append({
            "designation": desig,
            "cohort_size": len(vals),
            "median_ctc": round(statistics.median(vals)),
            "average_ctc": round(statistics.mean(vals)),
        })

    return {
        "institution": dict(inst),
        "total_students": len(student_ids),
        "placed_students": len(placed_student_ids),
        "verified_offers": len(verified_offers),
        "pending_verifications": len(pending_verif),
        "lifecycle_breakdown": {
            "offered": lifecycle_counts.get("offered", 0),
            "accepted": lifecycle_counts.get("accepted", 0),
            "declined": lifecycle_counts.get("declined", 0),
            "withdrawn": lifecycle_counts.get("withdrawn", 0),
            "joined": lifecycle_counts.get("joined", 0),
        },
        "company_stats": [{"company": k, "verified_offers": v} for k, v in company_counts.most_common(15)],
        "role_stats": [{"role": k, "verified_offers": v} for k, v in role_counts.most_common(15)],
        "verification_alerts": verification_alerts[:15],
        "designation_compensation_trends": sorted(desig_trends, key=lambda x: x["median_ctc"], reverse=True),
        "suppressed_small_cohorts": suppressed_groups,
        "fraud_alerts": [dict(a) for a in alerts],
        "privacy_notice": "Raw offer PDFs are never exposed to Placement Coordinators. Individual compensation is masked unless explicitly consented under institutional policy.",
    }


@router.get("/records")
def placement_student_records(
    request: Request,
    institution_id: Optional[int] = None,
    lifecycle_status: Optional[str] = None,
    user: dict = Depends(require_roles(ROLE_PLACEMENT_COORDINATOR, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Authorized student placement records strictly isolated to the coordinator's institution."""
    inst_id = _resolve_inst_id(user, institution_id, request)
    with get_db() as conn:
        inst = conn.execute("SELECT allow_comp_analytics FROM institutions WHERE id = ?", (inst_id,)).fetchone()
        clauses = ["im.institution_id = ?", "im.member_role = 'student'", "im.is_active = 1", "o.deleted_at IS NULL"]
        params: list[Any] = [inst_id]
        if lifecycle_status:
            clauses.append("o.lifecycle_status = ?")
            params.append(lifecycle_status)

        rows = conn.execute(
            f"""
            SELECT o.id AS offer_id, o.offer_code, o.company_name, o.designation, o.work_location,
                   o.issue_date, o.joining_date, o.overall_status AS verification_status, o.lifecycle_status,
                   o.annual_ctc_enc, u.full_name AS student_name, im.student_roll_no, im.branch,
                   im.graduation_year, im.comp_visibility_consent
            FROM institution_members im
            JOIN users u ON u.id = im.user_id
            JOIN offers o ON o.candidate_id = im.user_id
            WHERE {' AND '.join(clauses)}
            ORDER BY o.id DESC
            """,
            params,
        ).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        enc = d.pop("annual_ctc_enc", None)
        if inst and inst["allow_comp_analytics"] and d["comp_visibility_consent"]:
            d["annual_ctc"] = decrypt_field(enc)
        else:
            d["annual_ctc"] = "Protected (Consent Required)"
        # Strictly exclude offer document paths / raw PDF links
        d["offer_document_access"] = "Restricted (Coordinator Privacy Policy)"
        items.append(d)
    return {"institution_id": inst_id, "items": items}


@router.get("/export-csv")
def export_placement_report_csv(
    request: Request,
    institution_id: Optional[int] = None,
    user: dict = Depends(require_roles(ROLE_PLACEMENT_COORDINATOR, ROLE_SUPER_ADMIN)),
) -> StreamingResponse:
    """Export permitted placement records as a CSV report (privacy-preserving, college-isolated)."""
    data = placement_student_records(request=request, institution_id=institution_id, user=user)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Roll No", "Student Name", "Branch", "Grad Year", "Company", "Designation", "Location", "Offer Code", "Verification Status", "Lifecycle Status", "Annual CTC (Policy-Gated)", "Joining Date"])
    for r in data["items"]:
        writer.writerow([
            r.get("student_roll_no") or "",
            r.get("student_name") or "",
            r.get("branch") or "",
            r.get("graduation_year") or "",
            r.get("company_name") or "",
            r.get("designation") or "",
            r.get("work_location") or "",
            r.get("offer_code") or "",
            r.get("verification_status") or "",
            r.get("lifecycle_status") or "",
            r.get("annual_ctc") or "",
            r.get("joining_date") or "",
        ])
    log_audit_event(action="placement_report_exported", target_resource="institution", target_id=data["institution_id"], actor_id=user["id"], actor_role=user["role"])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=OfferTrust_Placement_Report_Inst{data['institution_id']}.csv"},
    )


class StudentConsentBody(BaseModel):
    comp_visibility_consent: bool


@router.put("/my-consent")
def update_student_institution_consent(
    body: StudentConsentBody,
    user: dict = Depends(require_roles(ROLE_CANDIDATE, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Allow a student to grant or revoke compensation visibility consent for their Placement Coordinator."""
    val = 1 if body.comp_visibility_consent else 0
    with get_db() as conn:
        cur = conn.execute(
            "UPDATE institution_members SET comp_visibility_consent = ? WHERE user_id = ? AND member_role = 'student' AND is_active = 1",
            (val, user["id"]),
        )
        updated = cur.rowcount
    log_audit_event(action="student_institution_consent_updated", target_resource="institution_member", target_id=user["id"], actor_id=user["id"], actor_role=user["role"], context={"comp_visibility_consent": body.comp_visibility_consent})
    return {"comp_visibility_consent": body.comp_visibility_consent, "updated_memberships": updated}

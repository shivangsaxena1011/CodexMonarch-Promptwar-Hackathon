"""Module F & H: Fraud Reporting, Evidence Management, Investigations, Appeals, and Live Fraud Relationship Graph (/api/v1/fraud)."""
from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from pydantic import BaseModel, Field

from app.core.audit import create_notification, log_audit_event, log_security_event
from app.core.database import get_db
from app.core.security import (
    ROLE_INVESTIGATOR,
    ROLE_SUPER_ADMIN,
    get_current_user,
    require_roles,
    utc_now_iso,
)
from app.services.document_engine import store_private_file, validate_and_scan_upload

router = APIRouter(prefix="/fraud", tags=["Fraud Investigation & Graph"])

FRAUD_CATEGORIES = {
    "fake_offer_letter",
    "company_impersonation",
    "fake_recruiter",
    "fake_job_posting",
    "salary_misrepresentation",
    "unauthorized_document_modification",
    "recruitment_fee_scam",
    "identity_misuse",
    "suspicious_payment_request",
    "other_recruitment_fraud",
}

REGISTRY_ENTITY_TYPES = {
    "candidate",
    "hr_professional",
    "company",
    "recruitment_domain",
    "recruitment_campaign",
    "impersonating_domain",
    "fake_campaign",
    "fraudulent_job",
    "scam_contact",
    "fraud_pattern",
}


class SubmitFraudReportBody(BaseModel):
    category: str
    description: str = Field(..., min_length=10, max_length=3000)
    organization_name: Optional[str] = ""
    organization_id: Optional[int] = None
    suspected_recruiter: Optional[str] = ""
    suspected_domain: Optional[str] = ""
    related_offer_id: Optional[int] = None
    is_confidential: bool = False


class AddNoteBody(BaseModel):
    note_type: str = Field(default="internal")
    content: str = Field(..., min_length=3, max_length=2000)


class RecordDecisionBody(BaseModel):
    outcome: str
    reasoning: str = Field(..., min_length=10, max_length=3000)
    evidence_refs: list[str] = Field(default_factory=list)
    recommend_registry: bool = False
    registry_entity_type: Optional[str] = "recruitment_domain"
    registry_entity_name: Optional[str] = None
    registry_entity_identifier: Optional[str] = None


class CreateAppealBody(BaseModel):
    investigation_id: int
    reason: str = Field(..., min_length=10, max_length=2000)
    supporting_details: Optional[str] = ""


class ResolveAppealBody(BaseModel):
    status: str
    resolution_notes: str = Field(..., min_length=5, max_length=2000)


@router.get("/reports")
def list_fraud_reports(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """List fraud reports accessible to the current user with investigation linkages."""
    with get_db() as conn:
        if user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN):
            rows = conn.execute(
                """
                SELECT fr.*, i.id AS investigation_id, i.priority, i.assigned_investigator_id, u.full_name AS reporter_name
                FROM fraud_reports fr
                LEFT JOIN investigations i ON i.report_id = fr.id
                JOIN users u ON u.id = fr.reporter_id
                ORDER BY fr.id DESC LIMIT 100
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT fr.*, i.id AS investigation_id, i.priority
                FROM fraud_reports fr
                LEFT JOIN investigations i ON i.report_id = fr.id
                WHERE fr.reporter_id = ?
                ORDER BY fr.id DESC LIMIT 100
                """,
                (user["id"],),
            ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/reports", status_code=status.HTTP_201_CREATED)
def submit_fraud_report(body: SubmitFraudReportBody, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Submit a fraud allegation into private investigation — NEVER creates a public blacklist automatically."""
    cat = body.category.strip().lower()
    if cat not in FRAUD_CATEGORIES:
        raise HTTPException(status_code=400, detail=f"Invalid category. Choose from: {sorted(FRAUD_CATEGORIES)}")

    now = utc_now_iso()
    report_uid = f"FR-{uuid.uuid4().hex[:10].upper()}"

    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO fraud_reports
                (report_uid, reporter_id, category, description, organization_name, organization_id,
                 suspected_recruiter, suspected_domain, related_offer_id, is_confidential, status, is_demo, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'submitted', 0, ?, ?)
            """,
            (
                report_uid, user["id"], cat, body.description.strip(), body.organization_name or "",
                body.organization_id, body.suspected_recruiter or "", (body.suspected_domain or "").strip().lower(),
                body.related_offer_id, 1 if body.is_confidential else 0, now, now,
            ),
        )
        report_id = cur.lastrowid

        inv_user = conn.execute("SELECT id FROM users WHERE role = 'investigator' AND is_active = 1 ORDER BY id ASC LIMIT 1").fetchone()
        priority = "high" if cat in ("recruitment_fee_scam", "company_impersonation", "fake_offer_letter") else "medium"
        inv_cur = conn.execute(
            "INSERT INTO investigations (report_id, assigned_investigator_id, priority, status, created_at, updated_at) VALUES (?, ?, ?, 'initial_review', ?, ?)",
            (report_id, inv_user["id"] if inv_user else None, priority, now, now),
        )
        inv_id = inv_cur.lastrowid

        if inv_user:
            create_notification(
                user_id=inv_user["id"],
                title="New Fraud Investigation Assigned",
                message=f"Report {report_uid} ({cat.replace('_', ' ')}) assigned for private review.",
                category="investigation",
                link_path="/investigator/cases",
            )

    log_audit_event(action="fraud_report_submitted", target_resource="fraud_report", target_id=report_id, actor_id=user["id"], actor_role=user["role"], context={"report_uid": report_uid, "investigation_id": inv_id})
    return {"id": report_id, "report_uid": report_uid, "investigation_id": inv_id, "status": "submitted", "registry_published": False}


@router.get("/reports/{report_id}")
def get_fraud_report(report_id: int, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Retrieve full details of a fraud report including linked evidence, notes, and decisions."""
    with get_db() as conn:
        rep = conn.execute("SELECT * FROM fraud_reports WHERE id = ?", (report_id,)).fetchone()
        if not rep:
            raise HTTPException(status_code=404, detail="Fraud report not found.")
        if user["role"] not in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN) and rep["reporter_id"] != user["id"]:
            raise HTTPException(status_code=403, detail="Access denied.")
        evidence = conn.execute("SELECT id, evidence_uid, evidence_type, original_filename, sha256_hash, version_number, created_at FROM evidence_items WHERE report_id = ? ORDER BY id DESC", (report_id,)).fetchall()
        inv = conn.execute("SELECT * FROM investigations WHERE report_id = ?", (report_id,)).fetchone()
        notes = []
        decisions = []
        appeals = []
        if inv:
            if user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN):
                notes = [dict(n) for n in conn.execute("SELECT n.*, u.full_name AS author_name FROM investigation_notes n JOIN users u ON u.id = n.author_id WHERE n.investigation_id = ? ORDER BY n.id ASC", (inv["id"],)).fetchall()]
            else:
                notes = [dict(n) for n in conn.execute("SELECT n.*, u.full_name AS author_name FROM investigation_notes n JOIN users u ON u.id = n.author_id WHERE n.investigation_id = ? AND n.note_type != 'internal' ORDER BY n.id ASC", (inv["id"],)).fetchall()]
            decisions = [dict(d) for d in conn.execute("SELECT d.*, u.full_name AS decided_by_name FROM investigation_decisions d JOIN users u ON u.id = d.decided_by WHERE d.investigation_id = ? ORDER BY d.id DESC", (inv["id"],)).fetchall()]
            appeals = [dict(a) for a in conn.execute("SELECT a.* FROM appeals a WHERE a.investigation_id = ? ORDER BY a.id DESC", (inv["id"],)).fetchall()]
    return {"report": dict(rep), "evidence": [dict(e) for e in evidence], "investigation": dict(inv) if inv else None, "notes": notes, "decisions": decisions, "appeals": appeals}


class ClarificationBody(BaseModel):
    content: str = Field(..., min_length=5, max_length=2000)


@router.post("/reports/{report_id}/clarification", status_code=status.HTTP_201_CREATED)
def submit_party_clarification(report_id: int, body: ClarificationBody, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Allow reporter or investigator to record a party explanation / clarification on the investigation."""
    now = utc_now_iso()
    with get_db() as conn:
        rep = conn.execute("SELECT * FROM fraud_reports WHERE id = ?", (report_id,)).fetchone()
        if not rep:
            raise HTTPException(status_code=404, detail="Fraud report not found.")
        if user["role"] not in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN) and rep["reporter_id"] != user["id"]:
            raise HTTPException(status_code=403, detail="Access denied.")
        inv = conn.execute("SELECT id FROM investigations WHERE report_id = ?", (report_id,)).fetchone()
        if not inv:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        cur = conn.execute(
            "INSERT INTO investigation_notes (investigation_id, author_id, note_type, content, created_at) VALUES (?, ?, 'party_response', ?, ?)",
            (inv["id"], user["id"], body.content.strip(), now),
        )
    log_audit_event(action="party_clarification_submitted", target_resource="investigation", target_id=inv["id"], actor_id=user["id"], actor_role=user["role"])
    return {"id": cur.lastrowid, "note_type": "party_response"}


@router.post("/reports/{report_id}/evidence", status_code=status.HTTP_201_CREATED)
async def upload_report_evidence(
    report_id: int,
    evidence_type: str = Form("document"),
    file: UploadFile = File(...),
    user: dict = Depends(get_current_user),
) -> dict[str, Any]:
    """Upload cryptographic evidence file attached to a fraud report with SHA-256 integrity scan."""
    with get_db() as conn:
        rep = conn.execute("SELECT * FROM fraud_reports WHERE id = ?", (report_id,)).fetchone()
        if not rep:
            raise HTTPException(status_code=404, detail="Fraud report not found.")
        if user["role"] not in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN) and rep["reporter_id"] != user["id"]:
            raise HTTPException(status_code=403, detail="Access denied.")

    data = await file.read()
    scan = validate_and_scan_upload(file.filename or "evidence.pdf", file.content_type, data)
    if not scan["ok"]:
        raise HTTPException(status_code=400, detail=scan["reason"])

    stored_name, stored_path = store_private_file(scan["safe_name"], data)
    ev_uid = f"EV-{uuid.uuid4().hex[:10].upper()}"
    now = utc_now_iso()

    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO evidence_items (evidence_uid, report_id, uploaded_by, evidence_type, original_filename, storage_path, sha256_hash, file_metadata_json, version_number, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
            (ev_uid, report_id, user["id"], evidence_type, scan["safe_name"], str(stored_path), scan["sha256"], json.dumps({"mime": scan["actual_mime"], "size": scan["file_size"]}), now),
        )
        ev_id = cur.lastrowid

    log_audit_event(action="evidence_uploaded", target_resource="evidence_item", target_id=ev_id, actor_id=user["id"], actor_role=user["role"], context={"sha256": scan["sha256"]})
    return {"id": ev_id, "evidence_uid": ev_uid, "sha256_hash": scan["sha256"], "original_filename": scan["safe_name"]}


@router.get("/investigations")
def list_investigations(user: dict = Depends(require_roles(ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """List all ongoing and past fraud investigations for assigned investigators and super admins."""
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT i.*, fr.report_uid, fr.category, fr.organization_name, fr.suspected_domain,
                   fr.suspected_recruiter, fr.description, fr.related_offer_id,
                   u.full_name AS assigned_investigator_name,
                   (SELECT COUNT(*) FROM evidence_items ei WHERE ei.report_id = fr.id) AS evidence_count
            FROM investigations i
            JOIN fraud_reports fr ON fr.id = i.report_id
            LEFT JOIN users u ON u.id = i.assigned_investigator_id
            ORDER BY i.id DESC
            """
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.get("/investigations/{investigation_id}")
def get_investigation_detail(investigation_id: int, user: dict = Depends(require_roles(ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Retrieve complete dossier for an active investigation including notes, decisions, and appeals."""
    with get_db() as conn:
        inv = conn.execute(
            "SELECT i.*, fr.report_uid, fr.category, fr.description, fr.organization_name, fr.suspected_domain, fr.suspected_recruiter, fr.related_offer_id, fr.reporter_id FROM investigations i JOIN fraud_reports fr ON fr.id = i.report_id WHERE i.id = ?",
            (investigation_id,),
        ).fetchone()
        if not inv:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        evidence = conn.execute("SELECT * FROM evidence_items WHERE report_id = ? ORDER BY id DESC", (inv["report_id"],)).fetchall()
        notes = conn.execute("SELECT n.*, u.full_name AS author_name FROM investigation_notes n JOIN users u ON u.id = n.author_id WHERE n.investigation_id = ? ORDER BY n.id ASC", (investigation_id,)).fetchall()
        decisions = conn.execute("SELECT d.*, u.full_name AS decided_by_name FROM investigation_decisions d JOIN users u ON u.id = d.decided_by WHERE d.investigation_id = ? ORDER BY d.id DESC", (investigation_id,)).fetchall()
        appeals = conn.execute("SELECT a.*, u.full_name AS submitted_by_name FROM appeals a JOIN users u ON u.id = a.submitted_by WHERE a.investigation_id = ? ORDER BY a.id DESC", (investigation_id,)).fetchall()
    return {
        "investigation": dict(inv),
        "evidence": [dict(e) for e in evidence],
        "notes": [dict(n) for n in notes],
        "decisions": [dict(d) for d in decisions],
        "appeals": [dict(a) for a in appeals],
    }


@router.post("/investigations/{investigation_id}/notes", status_code=status.HTTP_201_CREATED)
def add_investigation_note(
    investigation_id: int,
    body: AddNoteBody,
    user: dict = Depends(require_roles(ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Record an investigator internal memo or official party clarification inquiry."""
    if body.note_type not in ("internal", "party_request", "party_response"):
        raise HTTPException(status_code=400, detail="Invalid note type.")
    now = utc_now_iso()
    with get_db() as conn:
        inv = conn.execute("SELECT id, report_id FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
        if not inv:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        cur = conn.execute(
            "INSERT INTO investigation_notes (investigation_id, author_id, note_type, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (investigation_id, user["id"], body.note_type, body.content.strip(), now),
        )
        if body.note_type == "party_request":
            conn.execute("UPDATE investigations SET status = 'evidence_requested', updated_at = ? WHERE id = ?", (now, investigation_id))
            conn.execute("UPDATE fraud_reports SET status = 'evidence_requested', updated_at = ? WHERE id = ?", (now, inv["report_id"]))
        else:
            conn.execute("UPDATE investigations SET status = 'under_investigation', updated_at = ? WHERE id = ?", (now, investigation_id))
    return {"id": cur.lastrowid, "note_type": body.note_type}


@router.post("/investigations/{investigation_id}/decisions", status_code=status.HTTP_201_CREATED)
def record_investigation_decision(
    investigation_id: int,
    body: RecordDecisionBody,
    user: dict = Depends(require_roles(ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Formally conclude an investigation with evidence-backed findings and optional registry recommendation."""
    if body.outcome not in ("substantiated", "unsubstantiated", "inconclusive", "dismissed"):
        raise HTTPException(status_code=400, detail="Invalid decision outcome.")
    ent_type = (body.registry_entity_type or "recruitment_domain").strip().lower()
    if ent_type not in REGISTRY_ENTITY_TYPES:
        raise HTTPException(status_code=400, detail=f"Invalid registry entity type. Allowed: {sorted(REGISTRY_ENTITY_TYPES)}")

    now = utc_now_iso()
    reg_entry_id = None

    with get_db() as conn:
        inv = conn.execute(
            "SELECT i.*, fr.organization_name, fr.suspected_domain, fr.reporter_id, fr.report_uid FROM investigations i JOIN fraud_reports fr ON fr.id = i.report_id WHERE i.id = ?",
            (investigation_id,),
        ).fetchone()
        if not inv:
            raise HTTPException(status_code=404, detail="Investigation not found.")

        cur = conn.execute(
            "INSERT INTO investigation_decisions (investigation_id, decided_by, outcome, reasoning, evidence_refs_json, recommend_registry, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (investigation_id, user["id"], body.outcome, body.reasoning.strip(), json.dumps(body.evidence_refs), 1 if body.recommend_registry else 0, now),
        )
        decision_id = cur.lastrowid
        conn.execute("UPDATE investigations SET status = ?, updated_at = ? WHERE id = ?", (body.outcome, now, investigation_id))
        conn.execute("UPDATE fraud_reports SET status = ?, updated_at = ? WHERE id = ?", (body.outcome, now, inv["report_id"]))

        if body.outcome == "substantiated" and body.recommend_registry:
            entry_uid = f"REG-{uuid.uuid4().hex[:8].upper()}"
            ent_name = body.registry_entity_name or inv["organization_name"] or inv["suspected_domain"] or "Suspected Entity"
            ent_id = body.registry_entity_identifier or inv["suspected_domain"] or inv["report_uid"]
            r_cur = conn.execute(
                """
                INSERT INTO registry_entries
                    (entry_uid, entity_type, entity_name, entity_identifier, investigation_id, visibility_status,
                     summary, decision_authority_id, decision_timestamp, review_date, is_demo, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'restricted', ?, ?, ?, ?, 0, ?, ?)
                """,
                (entry_uid, ent_type, ent_name, ent_id, investigation_id, body.reasoning[:500], user["id"], now, now, now, now),
            )
            reg_entry_id = r_cur.lastrowid

    create_notification(
        user_id=inv["reporter_id"],
        title="Fraud Report Decision Recorded",
        message=f"Investigation for report {inv['report_uid']} reached outcome: {body.outcome}.",
        category="investigation",
    )
    log_audit_event(action="investigation_decision_recorded", target_resource="investigation", target_id=investigation_id, actor_id=user["id"], actor_role=user["role"], context={"outcome": body.outcome, "decision_id": decision_id})
    return {"decision_id": decision_id, "outcome": body.outcome, "registry_entry_id": reg_entry_id}


@router.get("/appeals")
def list_appeals(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """List appeals submitted by the user or all appeals if user is an investigator."""
    with get_db() as conn:
        if user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN):
            rows = conn.execute(
                "SELECT a.*, fr.report_uid, fr.organization_name, u.full_name AS submitted_by_name FROM appeals a JOIN investigations i ON i.id = a.investigation_id JOIN fraud_reports fr ON fr.id = i.report_id JOIN users u ON u.id = a.submitted_by ORDER BY a.id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT a.*, fr.report_uid, fr.organization_name FROM appeals a JOIN investigations i ON i.id = a.investigation_id JOIN fraud_reports fr ON fr.id = i.report_id WHERE a.submitted_by = ? ORDER BY a.id DESC",
                (user["id"],),
            ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/appeals", status_code=status.HTTP_201_CREATED)
def submit_appeal(body: CreateAppealBody, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Submit an appeal against an adverse investigation outcome with due process protections."""
    now = utc_now_iso()
    with get_db() as conn:
        inv = conn.execute(
            """
            SELECT i.id, i.report_id, fr.reporter_id, fr.organization_id
            FROM investigations i
            JOIN fraud_reports fr ON fr.id = i.report_id
            WHERE i.id = ?
            """,
            (body.investigation_id,),
        ).fetchone()
        if not inv:
            raise HTTPException(status_code=404, detail="Investigation not found.")

        org_ids = {m["organization_id"] for m in user.get("organizations", [])}
        is_authorized = (
            user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN)
            or inv["reporter_id"] == user["id"]
            or (inv["organization_id"] is not None and inv["organization_id"] in org_ids)
        )
        if not is_authorized:
            log_security_event(
                event_type="unauthorized_appeal_attempt",
                severity="high",
                user_id=user["id"],
                details={"investigation_id": body.investigation_id},
            )
            raise HTTPException(status_code=403, detail="Access denied: you are not a party to this investigation.")

        cur = conn.execute(
            "INSERT INTO appeals (investigation_id, submitted_by, reason, supporting_details, status, created_at) VALUES (?, ?, ?, ?, 'open', ?)",
            (body.investigation_id, user["id"], body.reason.strip(), body.supporting_details or "", now),
        )
        appeal_id = cur.lastrowid
        conn.execute("UPDATE investigations SET status = 'appealed', updated_at = ? WHERE id = ?", (now, body.investigation_id))
        conn.execute("UPDATE fraud_reports SET status = 'appealed', updated_at = ? WHERE id = ?", (now, inv["report_id"]))
        conn.execute(
            "UPDATE registry_entries SET visibility_status = 'appealed', updated_at = ? WHERE investigation_id = ? AND visibility_status = 'published_warning'",
            (now, body.investigation_id),
        )
    log_audit_event(action="appeal_submitted", target_resource="appeal", target_id=appeal_id, actor_id=user["id"], actor_role=user["role"], context={"investigation_id": body.investigation_id})
    return {"id": appeal_id, "investigation_id": body.investigation_id, "status": "open", "case_status": "appealed"}


@router.post("/appeals/{appeal_id}/resolve")
def resolve_appeal(
    appeal_id: int,
    body: ResolveAppealBody,
    user: dict = Depends(require_roles(ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Resolve an appeal (upheld/overturned/under_review) and synchronize registry entry status."""
    if body.status not in ("under_review", "upheld", "overturned"):
        raise HTTPException(status_code=400, detail="Invalid appeal resolution status.")
    now = utc_now_iso()
    with get_db() as conn:
        ap = conn.execute("SELECT * FROM appeals WHERE id = ?", (appeal_id,)).fetchone()
        if not ap:
            raise HTTPException(status_code=404, detail="Appeal not found.")
        conn.execute(
            "UPDATE appeals SET status = ?, resolution_notes = ?, reviewed_by = ?, resolved_at = ? WHERE id = ?",
            (body.status, body.resolution_notes.strip(), user["id"], now, appeal_id),
        )
        if body.status == "overturned":
            conn.execute("UPDATE investigations SET status = 'dismissed', updated_at = ? WHERE id = ?", (now, ap["investigation_id"]))
            conn.execute("UPDATE registry_entries SET visibility_status = 'dismissed', updated_at = ? WHERE investigation_id = ?", (now, ap["investigation_id"]))

    create_notification(
        user_id=ap["submitted_by"],
        title=f"Appeal Decision: {body.status.title()}",
        message=f"Your appeal #{appeal_id} was decided as '{body.status}'. Notes: {body.resolution_notes}",
        category="investigation",
    )
    log_audit_event(action="appeal_resolved", target_resource="appeal", target_id=appeal_id, actor_id=user["id"], actor_role=user["role"], context={"status": body.status})
    return {"id": appeal_id, "status": body.status}


@router.get("/graph")
def get_fraud_relationship_graph(user: dict = Depends(require_roles(ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN))) -> dict[str, Any]:
    """Build an entity-relationship graph of organizations, domains, offers, file hashes, and fraud leads."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    node_ids: set[str] = set()

    def add_node(nid: str, label: str, ntype: str, risk: str = "low", meta: Optional[dict] = None) -> None:
        """Register a unique entity node into the accumulator set."""
        if nid not in node_ids:
            node_ids.add(nid)
            nodes.append({"id": nid, "label": label, "type": ntype, "risk": risk, "meta": meta or {}})

    with get_db() as conn:
        org_rows = conn.execute("SELECT id, name, email_domain, verification_status FROM organizations WHERE deleted_at IS NULL").fetchall()
        offer_rows = conn.execute("SELECT id, offer_code, organization_id, company_name, overall_status FROM offers WHERE deleted_at IS NULL LIMIT 40").fetchall()
        doc_rows = conn.execute("SELECT id, offer_id, sha256_hash, original_filename FROM documents LIMIT 40").fetchall()
        report_rows = conn.execute("SELECT id, report_uid, category, status, organization_id, suspected_domain, suspected_recruiter, related_offer_id FROM fraud_reports LIMIT 40").fetchall()

    for o in org_rows:
        add_node(f"org:{o['id']}", o["name"], "organization", "low" if o["verification_status"] == "identity_confirmed" else "medium", dict(o))
        add_node(f"dom:{o['email_domain']}", o["email_domain"], "verified_domain", "low")
        edges.append({"source": f"org:{o['id']}", "target": f"dom:{o['email_domain']}", "label": "owns_domain", "confidence": "confirmed"})

    for of in offer_rows:
        risk = "high" if of["overall_status"] in ("suspicious_review_required", "not_verified") else ("medium" if of["overall_status"] == "revoked" else "low")
        add_node(f"offer:{of['id']}", of["offer_code"], "offer", risk, dict(of))
        if of["organization_id"]:
            edges.append({"source": f"org:{of['organization_id']}", "target": f"offer:{of['id']}", "label": "associated_offer", "confidence": "confirmed" if of["overall_status"] == "verified" else "investigative_lead"})

    for d in doc_rows:
        fp_id = f"fp:{d['sha256_hash'][:12]}"
        add_node(fp_id, f"SHA:{d['sha256_hash'][:10]}", "fingerprint", "info", {"filename": d["original_filename"]})
        if d["offer_id"]:
            edges.append({"source": f"offer:{d['offer_id']}", "target": fp_id, "label": "has_fingerprint", "confidence": "confirmed"})

    for fr in report_rows:
        risk = "high" if fr["status"] == "substantiated" else "medium"
        add_node(f"rep:{fr['id']}", fr["report_uid"], "fraud_report", risk, dict(fr))
        if fr["organization_id"]:
            edges.append({"source": f"rep:{fr['id']}", "target": f"org:{fr['organization_id']}", "label": "mentions_org", "confidence": "investigative_lead"})
        if fr["suspected_domain"]:
            add_node(f"sdom:{fr['suspected_domain']}", fr["suspected_domain"], "suspected_domain", risk)
            edges.append({"source": f"rep:{fr['id']}", "target": f"sdom:{fr['suspected_domain']}", "label": "implicated_domain", "confidence": "confirmed" if fr["status"] == "substantiated" else "investigative_lead"})
        if fr["suspected_recruiter"]:
            add_node(f"srec:{fr['suspected_recruiter']}", fr["suspected_recruiter"], "recruiter_lead", risk)
            edges.append({"source": f"rep:{fr['id']}", "target": f"srec:{fr['suspected_recruiter']}", "label": "implicated_contact", "confidence": "investigative_lead"})
        if fr["related_offer_id"]:
            edges.append({"source": f"rep:{fr['id']}", "target": f"offer:{fr['related_offer_id']}", "label": "references_offer", "confidence": "confirmed"})

    return {
        "nodes": nodes,
        "edges": edges,
        "disclaimer": "Relationships are derived strictly from database records. Investigative leads are not automatic determinations of guilt.",
    }

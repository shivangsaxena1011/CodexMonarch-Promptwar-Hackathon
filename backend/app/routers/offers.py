"""Offers lifecycle, candidate upload/extraction, HR issuance, versioning, status history, and PDF download (/api/v1/offers)."""
from __future__ import annotations

import json
import re
import uuid
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.core.audit import create_notification, log_audit_event, log_security_event
from app.core.config import GENERATED_DIR
from app.core.database import get_db
from app.core.security import (
    ROLE_CANDIDATE,
    ROLE_COMPANY_ADMIN,
    ROLE_HR,
    ROLE_INVESTIGATOR,
    ROLE_PLACEMENT_COORDINATOR,
    ROLE_SUPER_ADMIN,
    assert_org_membership,
    decrypt_field,
    encrypt_field,
    get_current_user,
    require_roles,
    utc_now_iso,
)
from app.services.credentials_service import issue_verifiable_credential
from app.services.document_engine import (
    analyze_offer_anomalies,
    extract_document_content,
    extract_structured_fields,
    store_private_file,
    validate_and_scan_upload,
)
from app.services.duplicate_engine import normalize_text, redact_duplicate_matches, run_duplicate_and_conflict_analysis
from app.services.pdf_generator import generate_offer_pdf

router = APIRouter(prefix="/offers", tags=["Offers"])

VALID_LIFECYCLE_STATUSES = {"offered", "accepted", "declined", "withdrawn", "joined"}


class ConfirmFieldsRequest(BaseModel):
    company_name: Optional[str] = None
    candidate_name: Optional[str] = None
    candidate_email: Optional[str] = None
    designation: Optional[str] = None
    department: Optional[str] = None
    work_location: Optional[str] = None
    offer_code: Optional[str] = None
    issue_date: Optional[str] = None
    joining_date: Optional[str] = None
    annual_ctc: Optional[str] = None
    base_salary: Optional[str] = None
    variable_comp: Optional[str] = None
    joining_bonus: Optional[str] = None
    benefits_text: Optional[str] = None
    signatory_name: Optional[str] = None
    signatory_designation: Optional[str] = None
    company_contact: Optional[str] = None
    change_reason: Optional[str] = "Candidate confirmed/corrected extracted fields"


class RequestVerificationBody(BaseModel):
    organization_id: Optional[int] = None


class HRIssueOfferRequest(BaseModel):
    organization_id: int
    candidate_name: str
    candidate_email: str
    designation: str
    department: str = "Engineering"
    work_location: str = "Bengaluru, India"
    offer_code: Optional[str] = None
    issue_date: str
    joining_date: str
    annual_ctc: str
    base_salary: str
    variable_comp: str = "0"
    joining_bonus: str = "0"
    benefits_text: str = "Health Insurance, Flexible Work"
    signatory_name: str = "Authorized HR Signatory"
    signatory_designation: str = "Head of Talent Acquisition"
    company_contact: str = "hr@company.example"
    experience_band: str = "Mid (3-5 yrs)"


class LifecycleUpdateBody(BaseModel):
    new_status: str = Field(..., description="offered, accepted, declined, withdrawn, joined")
    reason: str = Field(..., min_length=3, max_length=400)
    evidence_ref: Optional[str] = ""


class RevokeOfferBody(BaseModel):
    reason: str = Field(..., min_length=3, max_length=300)


def _to_float(val: Any) -> float:
    s = re.sub(r"[^\d.]", "", str(val or "").replace(",", ""))
    try:
        return float(s)
    except ValueError:
        return 0.0


def _hydrate_offer(row: Any, include_comp: bool = True) -> dict[str, Any]:
    d = dict(row)
    ctc = decrypt_field(d.pop("annual_ctc_enc", None))
    base = decrypt_field(d.pop("base_salary_enc", None))
    var = decrypt_field(d.pop("variable_comp_enc", None))
    bonus = decrypt_field(d.pop("joining_bonus_enc", None))
    if include_comp:
        d["annual_ctc"] = ctc
        d["base_salary"] = base
        d["variable_comp"] = var
        d["joining_bonus"] = bonus
    d["verification_status"] = d["overall_status"]
    d["is_issuer_verified"] = d["overall_status"] == "verified"
    return d


def _assert_offer_access(offer: Any, user: dict, request: Request) -> None:
    if user["role"] in (ROLE_SUPER_ADMIN, ROLE_INVESTIGATOR):
        return
    if user["role"] == ROLE_CANDIDATE:
        if offer["candidate_id"] != user["id"] and offer["created_by"] != user["id"]:
            raise HTTPException(status_code=403, detail="Access denied: you do not own this offer.")
        return
    if user["role"] in (ROLE_HR, ROLE_COMPANY_ADMIN):
        if offer["organization_id"] is None:
            raise HTTPException(status_code=403, detail="Access denied: offer is not associated with your organization.")
        assert_org_membership(user, offer["organization_id"], request)
        return
    raise HTTPException(status_code=403, detail="Access denied.")


def _build_verification_explanation(
    *,
    overall_status: str,
    integrity_status: str,
    digital_signature_status: str,
    issuer_confirmation_status: str,
    duplicate_detection_status: str,
    anomalies: list[dict[str, Any]],
    duplicate_matches: list[dict[str, Any]],
    company_comparisons: Optional[list[dict[str, Any]]] = None,
    has_required_fields: bool = True,
) -> dict[str, Any]:
    """Assemble clear, human-understandable verification explanation detailing exactly what was checked, matched, and unverified."""
    what_was_checked = [
        "File signature (magic bytes), extension, size ceiling, and active-content/malware scan",
        "SHA-256 cryptographic file hash & 6-layer exact/near-duplicate fingerprint analysis",
        "Deterministic OCR/PDF text extraction & 17-field structured validation",
        "Date consistency, compensation math consistency, and PDF metadata inspection",
        "Comparison against registered organization records and company-issued offers",
    ]
    matched: list[str] = []
    did_not_match: list[str] = []
    unverified: list[str] = []

    if has_required_fields:
        matched.append("Required offer fields (company, candidate, designation, offer ID, issue date, CTC) extracted.")
    if integrity_status == "checks_passed_unverified_issuer":
        matched.append("Date logic and compensation breakdown math passed deterministic checks.")
    if duplicate_detection_status == "no_duplicates_found":
        matched.append("No conflicting duplicate or altered-offer records found.")
    elif duplicate_detection_status == "same_template":
        matched.append("Matches known company template with a unique Offer ID (legitimate template reuse, not flagged as fraud).")

    for c in (company_comparisons or []):
        if c.get("matched_fields"):
            matched.append(f"Matched HR-issued record {c['issued_offer_code']} ({c['company_name']}): {', '.join(c['matched_fields'])}.")
        if c.get("mismatched_fields"):
            did_not_match.append(f"Mismatch vs HR-issued record {c['issued_offer_code']}: {'; '.join(c['mismatched_fields'])}.")

    for a in anomalies:
        if a.get("severity") in ("high", "medium"):
            did_not_match.append(a.get("message", a.get("code", "Anomaly detected")))
        elif a.get("severity") == "low":
            unverified.append(a.get("message", ""))

    for m in duplicate_matches:
        if m.get("classification") in ("suspected_modification", "reused_offer_identifier", "conflicting_offer_details"):
            did_not_match.append(f"{m.get('classification')}: {'; '.join(m.get('signals', []))}")

    if digital_signature_status == "missing_digital_signature":
        unverified.append("No cryptographic PDF digital signature embedded in document.")
    elif digital_signature_status == "embedded_unverified_ca":
        unverified.append("Embedded PDF signature present, but certificate chain requires external CA validation.")

    if issuer_confirmation_status != "confirmed" and overall_status != "verified":
        unverified.append("Independent HR / Issuer attestation has not yet confirmed this offer.")

    reason_map = {
        "verified": "Offer is Verified because an authorized HR/Issuer representative confirmed issuance and minted an Ed25519 credential.",
        "pending_issuer_verification": "Offer is Pending Verification because automated document checks completed, but independent HR/Issuer attestation is still required (Proof over PDFs).",
        "suspicious_review_required": "Offer requires review due to high-risk anomalies or conflicting duplicate/company-record signals.",
        "rejected": "Offer was Rejected by the target organization's HR/Issuer.",
        "revoked": "Offer and its verification credential were Revoked by the issuing organization.",
        "expired": "Offer verification has Expired.",
    }
    return {
        "what_was_checked": what_was_checked,
        "matched": matched,
        "did_not_match": did_not_match,
        "unverified": unverified,
        "status_reason": reason_map.get(overall_status, f"Current status: {overall_status}"),
    }


@router.get("")
def list_offers(
    request: Request,
    status_filter: Optional[str] = None,
    lifecycle_filter: Optional[str] = None,
    sort_by: Optional[str] = None,
    q: Optional[str] = None,
    user: dict = Depends(get_current_user),
) -> dict[str, Any]:
    """List offers scoped by candidate ownership, organization membership, or admin role with filtering and sorting."""
    if user["role"] == ROLE_PLACEMENT_COORDINATOR:
        log_security_event(
            event_type="coordinator_raw_offers_blocked",
            severity="high",
            user_id=user["id"],
            ip_address=request.client.host if request.client else "local",
            details={"path": "/api/v1/offers"},
        )
        raise HTTPException(status_code=403, detail="Access denied: Placement Coordinators must use college-isolated /api/v1/placement/records.")
    with get_db() as conn:
        clauses = ["o.deleted_at IS NULL"]
        params: list[Any] = []

        if user["role"] == ROLE_CANDIDATE:
            clauses.append("(o.candidate_id = ? OR o.created_by = ?)")
            params.extend([user["id"], user["id"]])
        elif user["role"] in (ROLE_HR, ROLE_COMPANY_ADMIN):
            org_ids = [m["organization_id"] for m in user["organizations"]]
            if not org_ids:
                return {"items": []}
            placeholders = ",".join("?" for _ in org_ids)
            clauses.append(f"o.organization_id IN ({placeholders})")
            params.extend(org_ids)

        if status_filter:
            clauses.append("o.overall_status = ?")
            params.append(status_filter)
        if lifecycle_filter:
            clauses.append("o.lifecycle_status = ?")
            params.append(lifecycle_filter)
        if q:
            like = f"%{q.strip()}%"
            clauses.append("(o.company_name LIKE ? OR o.designation LIKE ? OR o.offer_code LIKE ? OR o.candidate_name LIKE ?)")
            params.extend([like, like, like, like])

        sql = f"""
            SELECT o.*,
                   (SELECT c.credential_uid FROM credentials c WHERE c.offer_id = o.id ORDER BY c.id DESC LIMIT 1) AS credential_uid,
                   (SELECT d.id FROM documents d WHERE d.offer_id = o.id ORDER BY d.id DESC LIMIT 1) AS latest_document_id
            FROM offers o
            WHERE {' AND '.join(clauses)}
            ORDER BY o.id DESC
            LIMIT 100
        """
        rows = conn.execute(sql, params).fetchall()

    items = [_hydrate_offer(r) for r in rows]
    if sort_by == "ctc_desc":
        items.sort(key=lambda x: _to_float(x.get("annual_ctc")), reverse=True)
    elif sort_by == "ctc_asc":
        items.sort(key=lambda x: _to_float(x.get("annual_ctc")))
    elif sort_by == "joining_date":
        items.sort(key=lambda x: x.get("joining_date") or "9999-99-99")
    return {"items": items}


def _persist_uploaded_offer_and_doc(
    conn,
    *,
    user: dict[str, Any],
    offer_code: str,
    candidate_name: str,
    company_name: str,
    designation: str,
    fields_map: dict[str, str],
    scan: dict[str, Any],
    stored_name: str,
    stored_path: str,
    extracted_doc: dict[str, Any],
    structured: list[dict[str, Any]],
    now: str,
) -> tuple[int, int]:
    """Insert initial offer, version snapshot, document row, and batch-insert extracted fields."""
    org = conn.execute("SELECT id FROM organizations WHERE LOWER(name) = LOWER(?) AND deleted_at IS NULL", (company_name,)).fetchone()
    org_id = org["id"] if org else None

    cur = conn.execute(
        """
        INSERT INTO offers
            (offer_code, candidate_id, candidate_name, candidate_email, organization_id, company_name,
             designation, department, work_location, issue_date, joining_date,
             annual_ctc_enc, base_salary_enc, variable_comp_enc, joining_bonus_enc,
             benefits_text, signatory_name, signatory_designation, company_contact,
             source_type, overall_status, lifecycle_status, current_version, is_demo,
             created_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_upload',
                'pending_issuer_verification', 'offered', 1, 0, ?, ?, ?)
        """,
        (
            offer_code,
            user["id"] if user["role"] == ROLE_CANDIDATE else None,
            candidate_name,
            fields_map.get("candidate_email") or user["email"],
            org_id,
            company_name,
            designation,
            fields_map.get("department") or "",
            fields_map.get("work_location") or "",
            fields_map.get("issue_date") or "",
            fields_map.get("joining_date") or "",
            encrypt_field(fields_map.get("annual_ctc") or ""),
            encrypt_field(fields_map.get("base_salary") or ""),
            encrypt_field(fields_map.get("variable_comp") or ""),
            encrypt_field(fields_map.get("joining_bonus") or ""),
            fields_map.get("benefits_text") or "",
            fields_map.get("signatory_name") or "",
            fields_map.get("signatory_designation") or "",
            fields_map.get("company_contact") or "",
            user["id"],
            now,
            now,
        ),
    )
    offer_id = cur.lastrowid

    conn.execute(
        "INSERT INTO offer_versions (offer_id, version_number, snapshot_json, change_reason, changed_by, created_at) VALUES (?, 1, ?, 'Initial document upload & extraction', ?, ?)",
        (offer_id, json.dumps(fields_map), user["id"], now),
    )

    norm_text = normalize_text(extracted_doc["raw_text"])
    doc_cur = conn.execute(
        """
        INSERT INTO documents
            (offer_id, uploaded_by, original_filename, stored_filename, storage_path, mime_type,
             file_size, sha256_hash, page_count, extraction_method, raw_text, normalized_text,
             metadata_json, malware_status, is_demo, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'clean', 0, ?)
        """,
        (
            offer_id, user["id"], scan["safe_name"], stored_name, str(stored_path),
            scan["actual_mime"], scan["file_size"], scan["sha256"], extracted_doc["page_count"],
            extracted_doc["extraction_method"], extracted_doc["raw_text"], norm_text,
            json.dumps(extracted_doc["metadata"]), now,
        ),
    )
    doc_id = doc_cur.lastrowid

    conn.executemany(
        "INSERT INTO extracted_fields (document_id, offer_id, field_name, extracted_value, confirmed_value, confidence, extraction_source, is_user_corrected, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)",
        [
            (doc_id, offer_id, f["field_name"], f["extracted_value"], f["extracted_value"], f["confidence"], f["extraction_source"], now)
            for f in structured
        ],
    )
    return offer_id, doc_id


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_offer_document(
    request: Request,
    file: UploadFile = File(...),
    user: dict = Depends(require_roles(ROLE_CANDIDATE, ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Validate, securely store, extract structured fields, and analyze a candidate/HR uploaded offer document."""
    ip = request.client.host if request.client else "local"
    data = await file.read()
    scan = validate_and_scan_upload(file.filename or "offer.pdf", file.content_type, data)

    if not scan["ok"]:
        log_security_event(
            event_type="malicious_or_invalid_upload_blocked",
            severity="high" if scan.get("quarantine") else "medium",
            user_id=user["id"],
            ip_address=ip,
            details={"filename": file.filename, "reason": scan["reason"], "sha256": scan["sha256"]},
        )
        raise HTTPException(status_code=400, detail=scan["reason"])

    stored_name, stored_path = store_private_file(scan["safe_name"], data)
    extracted_doc = extract_document_content(stored_path, scan["actual_mime"])
    structured = extract_structured_fields(extracted_doc["raw_text"])
    fields_map = {f["field_name"]: f["extracted_value"] for f in structured}

    now = utc_now_iso()
    company_name = fields_map.get("company_name") or "Unidentified Organization"
    candidate_name = fields_map.get("candidate_name") or user["full_name"]
    designation = fields_map.get("designation") or "Unspecified Role"
    offer_code = fields_map.get("offer_code") or f"UPLOAD-{uuid.uuid4().hex[:8].upper()}"

    with get_db() as conn:
        offer_id, doc_id = _persist_uploaded_offer_and_doc(
            conn,
            user=user,
            offer_code=offer_code,
            candidate_name=candidate_name,
            company_name=company_name,
            designation=designation,
            fields_map=fields_map,
            scan=scan,
            stored_name=stored_name,
            stored_path=stored_path,
            extracted_doc=extracted_doc,
            structured=structured,
            now=now,
        )

    anomaly_res = analyze_offer_anomalies(
        fields_map,
        extracted_doc["metadata"],
        extracted_doc["has_crypto_sig"],
        candidate_user_name=user["full_name"] if user["role"] == ROLE_CANDIDATE else None,
    )
    dup_res = run_duplicate_and_conflict_analysis(
        document_id=doc_id,
        offer_id=offer_id,
        sha256_hash=scan["sha256"],
        raw_text=extracted_doc["raw_text"],
        page_count=extracted_doc["page_count"],
        perceptual_hash=extracted_doc["perceptual_hash"],
        fields_map=fields_map,
    )

    overall_status = "pending_issuer_verification"
    if dup_res["has_high_risk_signal"] or anomaly_res["document_integrity_status"] == "anomalies_detected":
        overall_status = "suspicious_review_required"

    non_zero_confs = [f["confidence"] for f in structured if f["confidence"] > 0]
    avg_conf = round(sum(non_zero_confs) / len(non_zero_confs), 2) if non_zero_confs else 0.0

    with get_db() as conn:
        conn.execute("UPDATE offers SET overall_status = ?, updated_at = ? WHERE id = ?", (overall_status, now, offer_id))
        conn.execute(
            """
            INSERT INTO verification_checks
                (offer_id, document_id, document_integrity_status, digital_signature_status,
                 issuer_confirmation_status, duplicate_detection_status, field_confidence_avg,
                 anomalies_json, duplicate_matches_json, summary_notes, checked_at)
            VALUES (?, ?, ?, ?, 'unconfirmed', ?, ?, ?, ?, ?, ?)
            """,
            (
                offer_id, doc_id, anomaly_res["document_integrity_status"], anomaly_res["digital_signature_status"],
                dup_res["duplicate_detection_status"], avg_conf, json.dumps(anomaly_res["anomalies"]),
                json.dumps(dup_res["matches"]),
                "Automated document intelligence complete. Issuer confirmation is required before Verified status can be granted.",
                now,
            ),
        )

    create_notification(
        user_id=user["id"],
        title="Offer Uploaded & Analyzed",
        message=f"Offer {offer_code} ({company_name}) processed. Verification status: {overall_status.replace('_', ' ')}.",
        category="info",
        link_path="/candidate/offers",
    )
    log_audit_event(action="offer_document_uploaded", target_resource="offer", target_id=offer_id, actor_id=user["id"], actor_role=user["role"], context={"document_id": doc_id, "sha256": scan["sha256"], "overall_status": overall_status})

    has_req = not any(a.get("code") == "missing_required_fields" for a in anomaly_res["anomalies"])
    explanation = _build_verification_explanation(
        overall_status=overall_status,
        integrity_status=anomaly_res["document_integrity_status"],
        digital_signature_status=anomaly_res["digital_signature_status"],
        issuer_confirmation_status="unconfirmed",
        duplicate_detection_status=dup_res["duplicate_detection_status"],
        anomalies=anomaly_res["anomalies"],
        duplicate_matches=dup_res["matches"],
        company_comparisons=dup_res.get("company_record_comparisons"),
        has_required_fields=has_req,
    )

    return {
        "offer_id": offer_id,
        "document_id": doc_id,
        "offer_code": offer_code,
        "overall_status": overall_status,
        "lifecycle_status": "offered",
        "sha256_hash": scan["sha256"],
        "extraction_method": extracted_doc["extraction_method"],
        "extracted_fields": structured,
        "document_integrity_status": anomaly_res["document_integrity_status"],
        "digital_signature_status": anomaly_res["digital_signature_status"],
        "issuer_confirmation_status": "unconfirmed",
        "duplicate_detection_status": dup_res["duplicate_detection_status"],
        "field_confidence_avg": avg_conf,
        "anomalies": anomaly_res["anomalies"],
        "duplicate_matches": dup_res["matches"],
        "company_record_comparisons": dup_res.get("company_record_comparisons", []),
        "verification_explanation": explanation,
    }


@router.get("/{offer_id}")
def get_offer(offer_id: int, request: Request, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Retrieve complete offer record including extracted fields, verification checks, versions, and audit history."""
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ? AND deleted_at IS NULL", (offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        _assert_offer_access(offer, user, request)

        docs = conn.execute("SELECT id, original_filename, mime_type, file_size, sha256_hash, page_count, extraction_method, metadata_json, created_at FROM documents WHERE offer_id = ? ORDER BY id DESC", (offer_id,)).fetchall()
        fields = conn.execute("SELECT * FROM extracted_fields WHERE offer_id = ? ORDER BY id ASC", (offer_id,)).fetchall()
        checks = conn.execute("SELECT * FROM verification_checks WHERE offer_id = ? ORDER BY id DESC LIMIT 1", (offer_id,)).fetchone()
        attestations = conn.execute("SELECT * FROM issuer_attestations WHERE offer_id = ? ORDER BY id DESC", (offer_id,)).fetchall()
        creds = conn.execute(
            "SELECT c.id, c.credential_uid, c.issuer_did, c.issued_at, c.expires_at, c.algorithm, cs.status AS credential_status FROM credentials c JOIN credential_status cs ON cs.credential_id = c.id WHERE c.offer_id = ? ORDER BY c.id DESC",
            (offer_id,),
        ).fetchall()
        versions = conn.execute("SELECT * FROM offer_versions WHERE offer_id = ? ORDER BY version_number DESC", (offer_id,)).fetchall()
        history = conn.execute(
            "SELECT h.*, u.full_name AS updated_by_name, u.role AS updated_by_role FROM offer_status_history h JOIN users u ON u.id = h.updated_by WHERE h.offer_id = ? ORDER BY h.id DESC",
            (offer_id,),
        ).fetchall()

    check_dict = dict(checks) if checks else None
    if check_dict:
        check_dict["anomalies"] = json.loads(check_dict.pop("anomalies_json", "[]"))
        raw_matches = json.loads(check_dict.pop("duplicate_matches_json", "[]"))
        check_dict["duplicate_matches"] = redact_duplicate_matches(raw_matches, user["role"])

    explanation = _build_verification_explanation(
        overall_status=offer["overall_status"],
        integrity_status=check_dict["document_integrity_status"] if check_dict else ("checks_passed_unverified_issuer" if offer["overall_status"] == "verified" else "pending"),
        digital_signature_status=check_dict["digital_signature_status"] if check_dict else ("ed25519_credential_issued" if offer["overall_status"] == "verified" else "missing_digital_signature"),
        issuer_confirmation_status=check_dict["issuer_confirmation_status"] if check_dict else ("confirmed" if offer["overall_status"] == "verified" else "unconfirmed"),
        duplicate_detection_status=check_dict["duplicate_detection_status"] if check_dict else "no_duplicates_found",
        anomalies=check_dict["anomalies"] if check_dict else [],
        duplicate_matches=check_dict["duplicate_matches"] if check_dict else [],
        has_required_fields=True,
    )

    return {
        "offer": _hydrate_offer(offer),
        "documents": [dict(d) for d in docs],
        "extracted_fields": [dict(f) for f in fields],
        "latest_check": check_dict,
        "verification_explanation": explanation,
        "attestations": [dict(a) for a in attestations],
        "credentials": [dict(c) for c in creds],
        "versions": [dict(v) for v in versions],
        "status_history": [dict(h) for h in history],
    }


@router.post("/{offer_id}/lifecycle")
def update_offer_lifecycle(
    offer_id: int,
    body: LifecycleUpdateBody,
    request: Request,
    user: dict = Depends(require_roles(ROLE_CANDIDATE, ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """
    Update Offer Lifecycle Status (strictly separate from Verification Status):
    Offered | Accepted | Declined | Withdrawn | Joined.
    Records complete status-change history and dispatches notifications.
    """
    new_st = body.new_status.strip().lower()
    if new_st not in VALID_LIFECYCLE_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid lifecycle status. Allowed: {sorted(VALID_LIFECYCLE_STATUSES)}")

    now = utc_now_iso()
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ? AND deleted_at IS NULL", (offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        _assert_offer_access(offer, user, request)

        if user["role"] == ROLE_CANDIDATE and new_st == "withdrawn":
            raise HTTPException(status_code=403, detail="Only authorized HR or Company Administrators can mark an offer Withdrawn.")
        if user["role"] in (ROLE_HR, ROLE_COMPANY_ADMIN) and new_st in ("accepted", "declined"):
            raise HTTPException(status_code=403, detail="Only the candidate can mark an offer Accepted or Declined.")

        prev_st = offer["lifecycle_status"]
        conn.execute("UPDATE offers SET lifecycle_status = ?, updated_at = ? WHERE id = ?", (new_st, now, offer_id))
        conn.execute(
            """
            INSERT INTO offer_status_history (offer_id, status_type, previous_status, new_status, updated_by, reason, evidence_ref, created_at)
            VALUES (?, 'lifecycle', ?, ?, ?, ?, ?, ?)
            """,
            (offer_id, prev_st, new_st, user["id"], body.reason.strip(), body.evidence_ref or "", now),
        )

        # Notify candidate & org HR members
        if offer["candidate_id"]:
            create_notification(
                user_id=offer["candidate_id"],
                title=f"Offer Lifecycle Updated: {new_st.title()}",
                message=f"Offer {offer['offer_code']} ({offer['company_name']}) changed from {prev_st} to {new_st}. Reason: {body.reason}",
                category="warning" if new_st == "withdrawn" else "info",
                link_path="/candidate/offers",
            )
        if offer["organization_id"]:
            hrs = conn.execute("SELECT user_id FROM organization_members WHERE organization_id = ? AND is_active = 1", (offer["organization_id"],)).fetchall()
            for m in hrs:
                if m["user_id"] != user["id"]:
                    create_notification(
                        user_id=m["user_id"],
                        title=f"Offer {offer['offer_code']} Marked {new_st.title()}",
                        message=f"{user['full_name']} updated Offer {offer['offer_code']} lifecycle from {prev_st} to {new_st}.",
                        category="info",
                        link_path="/hr/dashboard",
                    )

    log_audit_event(action="offer_lifecycle_updated", target_resource="offer", target_id=offer_id, actor_id=user["id"], actor_role=user["role"], context={"previous": prev_st, "new": new_st, "reason": body.reason})
    return {
        "offer_id": offer_id,
        "previous_lifecycle_status": prev_st,
        "lifecycle_status": new_st,
        "verification_status": offer["overall_status"],
        "updated_at": now,
    }


@router.put("/{offer_id}/fields")
def confirm_or_correct_fields(
    offer_id: int,
    body: ConfirmFieldsRequest,
    request: Request,
    user: dict = Depends(get_current_user),
) -> dict[str, Any]:
    """Candidate or HR confirms or corrects extracted offer fields, triggering snapshot version creation."""
    now = utc_now_iso()
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ? AND deleted_at IS NULL", (offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        _assert_offer_access(offer, user, request)
        if user["role"] == ROLE_CANDIDATE and offer["overall_status"] == "verified":
            log_security_event(
                event_type="verified_offer_tamper_blocked",
                severity="high",
                user_id=user["id"],
                ip_address=request.client.host if request.client else "local",
                details={"offer_id": offer_id},
            )
            raise HTTPException(status_code=403, detail="Verified offers cannot be modified by candidates; request an official HR correction.")

        updates = body.model_dump(exclude_unset=True)
        reason = updates.pop("change_reason", "Field correction")
        new_ver = offer["current_version"] + 1

        plain_cols = [
            "company_name", "candidate_name", "candidate_email", "designation", "department",
            "work_location", "offer_code", "issue_date", "joining_date", "benefits_text",
            "signatory_name", "signatory_designation", "company_contact",
        ]
        enc_map = {
            "annual_ctc": "annual_ctc_enc",
            "base_salary": "base_salary_enc",
            "variable_comp": "variable_comp_enc",
            "joining_bonus": "joining_bonus_enc",
        }

        set_parts = ["current_version = ?", "updated_at = ?"]
        vals: list[Any] = [new_ver, now]
        for col in plain_cols:
            if col in updates and updates[col] is not None:
                set_parts.append(f"{col} = ?")
                vals.append(updates[col])
        for k, col in enc_map.items():
            if k in updates and updates[k] is not None:
                set_parts.append(f"{col} = ?")
                vals.append(encrypt_field(updates[k]))

        vals.append(offer_id)
        conn.execute(f"UPDATE offers SET {', '.join(set_parts)} WHERE id = ?", vals)

        if updates:
            conn.executemany(
                "UPDATE extracted_fields SET confirmed_value = ?, is_user_corrected = 1, updated_at = ? WHERE offer_id = ? AND field_name = ?",
                [(str(fval), now, offer_id, fname) for fname, fval in updates.items()],
            )

        conn.execute(
            "INSERT INTO offer_versions (offer_id, version_number, snapshot_json, change_reason, changed_by, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (offer_id, new_ver, json.dumps(updates), reason, user["id"], now),
        )

    log_audit_event(action="offer_fields_updated", target_resource="offer", target_id=offer_id, actor_id=user["id"], actor_role=user["role"], context={"version": new_ver})
    return {"offer_id": offer_id, "current_version": new_ver, "status": "updated"}


@router.post("/{offer_id}/analyze")
def reanalyze_offer(offer_id: int, request: Request, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Re-run deterministic anomaly detection and multi-layer duplicate checks on an offer document."""
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ? AND deleted_at IS NULL", (offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        _assert_offer_access(offer, user, request)
        doc = conn.execute("SELECT * FROM documents WHERE offer_id = ? ORDER BY id DESC LIMIT 1", (offer_id,)).fetchone()
        if not doc:
            raise HTTPException(status_code=400, detail="No document attached to this offer.")
        fp = conn.execute("SELECT perceptual_hash FROM document_fingerprints WHERE document_id = ?", (doc["id"],)).fetchone()

    hydrated = _hydrate_offer(offer)
    fields_map = {k: str(hydrated.get(k) or "") for k in [
        "company_name", "candidate_name", "candidate_email", "designation", "department",
        "work_location", "offer_code", "issue_date", "joining_date", "annual_ctc",
        "base_salary", "variable_comp", "joining_bonus",
    ]}
    anomaly_res = analyze_offer_anomalies(fields_map, json.loads(doc["metadata_json"] or "{}"), False)
    dup_res = run_duplicate_and_conflict_analysis(
        document_id=doc["id"], offer_id=offer_id, sha256_hash=doc["sha256_hash"],
        raw_text=doc["raw_text"] or "", page_count=doc["page_count"],
        perceptual_hash=fp["perceptual_hash"] if fp else None, fields_map=fields_map,
    )
    now = utc_now_iso()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO verification_checks
                (offer_id, document_id, document_integrity_status, digital_signature_status,
                 issuer_confirmation_status, duplicate_detection_status, field_confidence_avg,
                 anomalies_json, duplicate_matches_json, summary_notes, checked_at)
            VALUES (?, ?, ?, ?, ?, ?, 0.9, ?, ?, 'Re-analysis completed.', ?)
            """,
            (
                offer_id, doc["id"], anomaly_res["document_integrity_status"], anomaly_res["digital_signature_status"],
                "confirmed" if offer["overall_status"] == "verified" else "unconfirmed",
                dup_res["duplicate_detection_status"], json.dumps(anomaly_res["anomalies"]),
                json.dumps(dup_res["matches"]), now,
            ),
        )
    explanation = _build_verification_explanation(
        overall_status=offer["overall_status"],
        integrity_status=anomaly_res["document_integrity_status"],
        digital_signature_status=anomaly_res["digital_signature_status"],
        issuer_confirmation_status="confirmed" if offer["overall_status"] == "verified" else "unconfirmed",
        duplicate_detection_status=dup_res["duplicate_detection_status"],
        anomalies=anomaly_res["anomalies"],
        duplicate_matches=dup_res["matches"],
        company_comparisons=dup_res.get("company_record_comparisons"),
    )
    return {
        "offer_id": offer_id,
        "anomalies": anomaly_res["anomalies"],
        "duplicate_detection_status": dup_res["duplicate_detection_status"],
        "duplicate_matches": dup_res["matches"],
        "company_record_comparisons": dup_res.get("company_record_comparisons", []),
        "verification_explanation": explanation,
    }


@router.post("/{offer_id}/verify", status_code=status.HTTP_201_CREATED)
def request_issuer_verification(
    offer_id: int,
    body: RequestVerificationBody,
    request: Request,
    user: dict = Depends(require_roles(ROLE_CANDIDATE, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Candidate initiates independent issuer verification workflow directed to target registered organization."""
    now = utc_now_iso()
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ? AND deleted_at IS NULL", (offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        _assert_offer_access(offer, user, request)

        org_id = body.organization_id or offer["organization_id"]
        if not org_id:
            org = conn.execute("SELECT id FROM organizations WHERE LOWER(name) = LOWER(?) AND deleted_at IS NULL", (offer["company_name"],)).fetchone()
            org_id = org["id"] if org else None
        if not org_id:
            raise HTTPException(status_code=400, detail="Please select a registered target organization for issuer verification.")

        existing_att = conn.execute(
            "SELECT id FROM issuer_attestations WHERE offer_id = ? AND organization_id = ? AND status = 'pending'",
            (offer_id, org_id),
        ).fetchone()
        if existing_att:
            raise HTTPException(status_code=409, detail="A verification request is already pending for this offer and organization.")

        conn.execute("UPDATE offers SET organization_id = ?, updated_at = ? WHERE id = ?", (org_id, now, offer_id))
        cur = conn.execute(
            "INSERT INTO issuer_attestations (offer_id, organization_id, requested_by, status, requested_at) VALUES (?, ?, ?, 'pending', ?)",
            (offer_id, org_id, user["id"], now),
        )
        attest_id = cur.lastrowid

        hr_members = conn.execute("SELECT user_id FROM organization_members WHERE organization_id = ? AND is_active = 1", (org_id,)).fetchall()
        for m in hr_members:
            create_notification(
                user_id=m["user_id"],
                title="New Offer Verification Request",
                message=f"Candidate requested verification for Offer {offer['offer_code']} ({offer['designation']}).",
                category="verification",
                link_path="/hr/dashboard",
            )

    log_audit_event(action="issuer_verification_requested", target_resource="issuer_attestation", target_id=attest_id, actor_id=user["id"], actor_role=user["role"], context={"offer_id": offer_id, "organization_id": org_id})
    return {"attestation_id": attest_id, "offer_id": offer_id, "organization_id": org_id, "status": "pending"}


@router.post("/issue", status_code=status.HTTP_201_CREATED)
def hr_issue_offer(
    body: HRIssueOfferRequest,
    request: Request,
    user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """Module C + PromptWars Req 5: HR issues official offer, preventing duplicate offer IDs within the same organization."""
    assert_org_membership(user, body.organization_id, request)
    now = utc_now_iso()
    offer_code = (body.offer_code or f"OT-{body.organization_id}-{uuid.uuid4().hex[:6].upper()}").strip()

    with get_db() as conn:
        org = conn.execute("SELECT * FROM organizations WHERE id = ?", (body.organization_id,)).fetchone()
        if not org:
            raise HTTPException(status_code=404, detail="Organization not found.")

        # Prevent duplicate offer IDs within the same organization
        dup_code = conn.execute(
            "SELECT id FROM offers WHERE organization_id = ? AND LOWER(offer_code) = LOWER(?) AND source_type = 'hr_issued' AND deleted_at IS NULL",
            (body.organization_id, offer_code),
        ).fetchone()
        if dup_code:
            raise HTTPException(status_code=409, detail=f"Offer ID '{offer_code}' already exists in {org['name']}. Offer IDs must be unique within an organization.")

        cand = conn.execute("SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (body.candidate_email,)).fetchone()
        cand_id = cand["id"] if cand else None

        cur = conn.execute(
            """
            INSERT INTO offers
                (offer_code, candidate_id, candidate_name, candidate_email, organization_id, company_name,
                 designation, department, work_location, issue_date, joining_date,
                 annual_ctc_enc, base_salary_enc, variable_comp_enc, joining_bonus_enc,
                 benefits_text, signatory_name, signatory_designation, company_contact,
                 experience_band, source_type, overall_status, lifecycle_status, current_version,
                 is_demo, created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'hr_issued', 'verified', 'offered', 1, 0, ?, ?, ?)
            """,
            (
                offer_code, cand_id, body.candidate_name, body.candidate_email, org["id"], org["name"],
                body.designation, body.department, body.work_location, body.issue_date, body.joining_date,
                encrypt_field(body.annual_ctc), encrypt_field(body.base_salary),
                encrypt_field(body.variable_comp), encrypt_field(body.joining_bonus),
                body.benefits_text, body.signatory_name, body.signatory_designation, body.company_contact,
                body.experience_band, user["id"], now, now,
            ),
        )
        offer_id = cur.lastrowid

        conn.execute(
            "INSERT INTO offer_versions (offer_id, version_number, snapshot_json, change_reason, changed_by, created_at) VALUES (?, 1, ?, 'Official HR issuance', ?, ?)",
            (offer_id, json.dumps(body.model_dump()), user["id"], now),
        )
        conn.execute(
            "INSERT INTO offer_status_history (offer_id, status_type, previous_status, new_status, updated_by, reason, created_at) VALUES (?, 'lifecycle', 'draft', 'offered', ?, 'Official HR offer issued', ?)",
            (offer_id, user["id"], now),
        )
        att_cur = conn.execute(
            "INSERT INTO issuer_attestations (offer_id, organization_id, requested_by, reviewed_by, status, confirmed_fields_json, remarks, requested_at, decided_at) VALUES (?, ?, ?, ?, 'confirmed', '{\"all_fields\": true}', 'Directly issued by authorized HR', ?, ?)",
            (offer_id, org["id"], user["id"], user["id"], now, now),
        )
        attest_id = att_cur.lastrowid

    cred = issue_verifiable_credential(offer_id=offer_id, organization_id=body.organization_id, attestation_id=attest_id, actor_id=user["id"])

    safe_code = re.sub(r"[^A-Za-z0-9._-]", "_", offer_code)[:60] or f"offer_{offer_id}"
    pdf_path = GENERATED_DIR / f"offer_{safe_code}.pdf"
    generate_offer_pdf(
        pdf_path,
        company_name=org["name"], legal_entity_name=org["legal_entity_name"], offer_code=offer_code,
        candidate_name=body.candidate_name, candidate_email=body.candidate_email, designation=body.designation,
        department=body.department, work_location=body.work_location, issue_date=body.issue_date,
        joining_date=body.joining_date, annual_ctc=body.annual_ctc, base_salary=body.base_salary,
        variable_comp=body.variable_comp, joining_bonus=body.joining_bonus, benefits_text=body.benefits_text,
        signatory_name=body.signatory_name, signatory_designation=body.signatory_designation,
        company_contact=body.company_contact, credential_uid=cred["credential_uid"],
        verify_url=cred["verify_url"], is_demo=False,
    )

    if cand_id:
        create_notification(
            user_id=cand_id,
            title="Verified Offer Issued",
            message=f"{org['name']} issued verified Offer {offer_code} for {body.designation} (Lifecycle: Offered).",
            category="verified",
            link_path="/candidate/wallet",
        )

    log_audit_event(action="hr_offer_issued", target_resource="offer", target_id=offer_id, actor_id=user["id"], actor_role=user["role"], context={"credential_uid": cred["credential_uid"]})
    return {"offer_id": offer_id, "offer_code": offer_code, "verification_status": "verified", "lifecycle_status": "offered", "credential": cred, "pdf_download_url": f"/api/v1/offers/{offer_id}/download-pdf"}


@router.get("/{offer_id}/versions")
def get_offer_versions(offer_id: int, request: Request, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Retrieve historical snapshot versions and field-level change history for an offer."""
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ?", (offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        _assert_offer_access(offer, user, request)
        rows = conn.execute("SELECT * FROM offer_versions WHERE offer_id = ? ORDER BY version_number DESC", (offer_id,)).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/{offer_id}/revoke")
def revoke_offer(
    offer_id: int,
    body: RevokeOfferBody,
    request: Request,
    user: dict = Depends(require_roles(ROLE_HR, ROLE_COMPANY_ADMIN, ROLE_SUPER_ADMIN)),
) -> dict[str, Any]:
    """HR revokes an offer and marks its cryptographic verification credential revoked."""
    now = utc_now_iso()
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ?", (offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        if offer["organization_id"]:
            assert_org_membership(user, offer["organization_id"], request)

        prev_ver = offer["overall_status"]
        prev_life = offer["lifecycle_status"]
        conn.execute("UPDATE offers SET overall_status = 'revoked', lifecycle_status = 'withdrawn', updated_at = ? WHERE id = ?", (now, offer_id))
        conn.execute(
            "INSERT INTO offer_status_history (offer_id, status_type, previous_status, new_status, updated_by, reason, created_at) VALUES (?, 'verification', ?, 'revoked', ?, ?, ?)",
            (offer_id, prev_ver, user["id"], body.reason, now),
        )
        conn.execute(
            "INSERT INTO offer_status_history (offer_id, status_type, previous_status, new_status, updated_by, reason, created_at) VALUES (?, 'lifecycle', ?, 'withdrawn', ?, ?, ?)",
            (offer_id, prev_life, user["id"], body.reason, now),
        )
        conn.execute(
            "UPDATE credential_status SET status = 'revoked', revocation_reason = ?, updated_by = ?, updated_at = ? WHERE credential_id IN (SELECT id FROM credentials WHERE offer_id = ?)",
            (body.reason, user["id"], now, offer_id),
        )
        if offer["candidate_id"]:
            create_notification(
                user_id=offer["candidate_id"],
                title="Offer Revoked & Withdrawn",
                message=f"Offer {offer['offer_code']} was revoked by issuer. Reason: {body.reason}",
                category="warning",
            )
    log_audit_event(action="offer_revoked", target_resource="offer", target_id=offer_id, actor_id=user["id"], actor_role=user["role"], context={"reason": body.reason})
    return {"offer_id": offer_id, "overall_status": "revoked", "lifecycle_status": "withdrawn"}


@router.get("/{offer_id}/download-pdf")
def download_offer_pdf(offer_id: int, request: Request, user: dict = Depends(get_current_user)) -> FileResponse:
    """Download official PDF document for an offer, dynamically regenerating it if not cached."""
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ?", (offer_id,)).fetchone()
        if not offer:
            raise HTTPException(status_code=404, detail="Offer not found.")
        _assert_offer_access(offer, user, request)
        org = conn.execute("SELECT * FROM organizations WHERE id = ?", (offer["organization_id"],)).fetchone() if offer["organization_id"] else None
        cred = conn.execute("SELECT credential_uid FROM credentials WHERE offer_id = ? ORDER BY id DESC LIMIT 1", (offer_id,)).fetchone()

    hydrated = _hydrate_offer(offer)
    safe_code = re.sub(r"[^A-Za-z0-9._-]", "_", str(hydrated["offer_code"]))[:60] or f"offer_{offer_id}"
    pdf_path = GENERATED_DIR / f"offer_{safe_code}.pdf"
    if not pdf_path.exists():
        generate_offer_pdf(
            pdf_path,
            company_name=hydrated["company_name"], legal_entity_name=org["legal_entity_name"] if org else hydrated["company_name"],
            offer_code=hydrated["offer_code"], candidate_name=hydrated["candidate_name"],
            candidate_email=hydrated["candidate_email"] or "", designation=hydrated["designation"],
            department=hydrated["department"] or "General", work_location=hydrated["work_location"] or "Remote",
            issue_date=hydrated["issue_date"] or "", joining_date=hydrated["joining_date"] or "",
            annual_ctc=str(hydrated.get("annual_ctc") or "N/A"), base_salary=str(hydrated.get("base_salary") or "N/A"),
            variable_comp=str(hydrated.get("variable_comp") or "N/A"), joining_bonus=str(hydrated.get("joining_bonus") or "N/A"),
            benefits_text=hydrated["benefits_text"] or "", signatory_name=hydrated["signatory_name"] or "Authorized Signatory",
            signatory_designation=hydrated["signatory_designation"] or "HR", company_contact=hydrated["company_contact"] or "",
            credential_uid=cred["credential_uid"] if cred else None, is_demo=bool(hydrated["is_demo"]),
        )
    return FileResponse(str(pdf_path), media_type="application/pdf", filename=f"OfferTrust_{hydrated['offer_code']}.pdf")

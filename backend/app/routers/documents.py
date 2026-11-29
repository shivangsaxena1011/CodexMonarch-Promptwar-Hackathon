"""Documents inspection, duplicate analysis, and authorized side-by-side comparison router (/api/v1/documents)."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.core.audit import log_security_event
from app.core.database import get_db
from app.core.security import (
    ROLE_INVESTIGATOR,
    ROLE_PLACEMENT_COORDINATOR,
    ROLE_SUPER_ADMIN,
    get_current_user,
)
from app.services.duplicate_engine import compare_two_documents, redact_duplicate_matches

router = APIRouter(prefix="/documents", tags=["Documents"])


def _assert_doc_access(doc_id: int, user: dict, request: Request) -> None:
    if user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN):
        return
    if user["role"] == ROLE_PLACEMENT_COORDINATOR:
        log_security_event(event_type="coordinator_raw_document_blocked", severity="high", user_id=user["id"], ip_address=request.client.host if request.client else "local", details={"document_id": doc_id})
        raise HTTPException(status_code=403, detail="Access denied: Placement Coordinators cannot access raw offer documents.")
    with get_db() as conn:
        doc = conn.execute(
            "SELECT d.uploaded_by, o.candidate_id, o.organization_id FROM documents d LEFT JOIN offers o ON o.id = d.offer_id WHERE d.id = ?",
            (doc_id,),
        ).fetchone()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")
    if doc["uploaded_by"] == user["id"] or doc["candidate_id"] == user["id"]:
        return
    org_ids = {m["organization_id"] for m in user.get("organizations", [])}
    if doc["organization_id"] in org_ids:
        return
    log_security_event(event_type="unauthorized_document_access", severity="high", user_id=user["id"], ip_address=request.client.host if request.client else "local", details={"document_id": doc_id})
    raise HTTPException(status_code=403, detail="Access denied to document.")


@router.get("/duplicates")
def list_duplicate_signals(user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """List duplicate and conflict signals with PII redaction for non-privileged roles."""
    if user["role"] == ROLE_PLACEMENT_COORDINATOR:
        raise HTTPException(status_code=403, detail="Access denied: Placement Coordinators use /api/v1/placement endpoints.")
    with get_db() as conn:
        if user["role"] in (ROLE_INVESTIGATOR, ROLE_SUPER_ADMIN):
            rows = conn.execute(
                """
                SELECT vc.*, o.offer_code, o.company_name, o.candidate_name, d.original_filename, d.sha256_hash
                FROM verification_checks vc
                JOIN offers o ON o.id = vc.offer_id
                LEFT JOIN documents d ON d.id = vc.document_id
                ORDER BY vc.id DESC LIMIT 60
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT vc.*, o.offer_code, o.company_name, o.candidate_name, d.original_filename, d.sha256_hash
                FROM verification_checks vc
                JOIN offers o ON o.id = vc.offer_id
                LEFT JOIN documents d ON d.id = vc.document_id
                WHERE o.candidate_id = ? OR o.created_by = ?
                ORDER BY vc.id DESC LIMIT 60
                """,
                (user["id"], user["id"]),
            ).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["anomalies"] = json.loads(d.pop("anomalies_json", "[]"))
        matches = json.loads(d.pop("duplicate_matches_json", "[]"))
        d["duplicate_matches"] = redact_duplicate_matches(matches, user["role"])
        items.append(d)
    return {"items": items}


@router.get("/compare")
def compare_documents(
    request: Request,
    doc_a: int = Query(..., description="First document ID"),
    doc_b: int = Query(..., description="Second document ID"),
    user: dict = Depends(get_current_user),
) -> dict[str, Any]:
    """Generate side-by-side text, field, and visual diff analysis between two documents."""
    _assert_doc_access(doc_a, user, request)
    _assert_doc_access(doc_b, user, request)
    result = compare_two_documents(doc_a, doc_b)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.get("/{document_id}")
def get_document(document_id: int, request: Request, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Fetch parsed metadata, page count, and hashes for an authorized document."""
    _assert_doc_access(document_id, user, request)
    with get_db() as conn:
        doc = conn.execute(
            """
            SELECT d.*, df.normalized_text_hash, df.perceptual_hash, df.structure_signature,
                   o.candidate_id, o.organization_id, o.offer_code
            FROM documents d
            LEFT JOIN document_fingerprints df ON df.document_id = d.id
            LEFT JOIN offers o ON o.id = d.offer_id
            WHERE d.id = ?
            """,
            (document_id,),
        ).fetchone()
        if not doc:
            raise HTTPException(status_code=404, detail="Document not found.")
    res = dict(doc)
    res["metadata"] = json.loads(res.pop("metadata_json", "{}"))
    res.pop("storage_path", None)
    return res


@router.get("/{document_id}/analysis")
def get_document_analysis(document_id: int, request: Request, user: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Fetch 6-layer verification checks and duplicate signals for an authorized document."""
    _assert_doc_access(document_id, user, request)
    with get_db() as conn:
        vc = conn.execute(
            "SELECT * FROM verification_checks WHERE document_id = ? ORDER BY id DESC LIMIT 1",
            (document_id,),
        ).fetchone()
        if not vc:
            raise HTTPException(status_code=404, detail="Analysis not found for this document.")
    d = dict(vc)
    d["anomalies"] = json.loads(d.pop("anomalies_json", "[]"))
    matches = json.loads(d.pop("duplicate_matches_json", "[]"))
    d["duplicate_matches"] = redact_duplicate_matches(matches, user["role"])
    return d

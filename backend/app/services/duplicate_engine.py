"""Module B: Multi-Layer Duplicate & Fraud Detection Engine + Document Diff Comparator."""
from __future__ import annotations

import difflib
import hashlib
import json
import math
import re
from collections import Counter
from typing import Any, Optional

from app.core.database import get_db
from app.core.security import decrypt_field, utc_now_iso


def redact_duplicate_matches(matches: list[dict[str, Any]], user_role: str) -> list[dict[str, Any]]:
    """Strip other candidates' PII/filenames from duplicate signals for non-privileged roles."""
    if user_role in ("investigator", "super_admin"):
        return matches
    cleaned: list[dict[str, Any]] = []
    for m in matches:
        item = dict(m)
        item.pop("matched_candidate", None)
        item.pop("matched_filename", None)
        cleaned.append(item)
    return cleaned


def normalize_text(text: str) -> str:
    """Layer 2 normalization: lowercase, collapse whitespace/line breaks, strip nonessential punctuation."""
    t = (text or "").lower()
    t = re.sub(r"[\r\n\t]+", " ", t)
    t = re.sub(r"[^\w\s₹$€£.,@/-]", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t


def build_structure_signature(raw_text: str, page_count: int) -> str:
    """Layer 3 document structure fingerprint: page count, line count buckets, heading pattern."""
    lines = [ln.strip() for ln in (raw_text or "").splitlines() if ln.strip()]
    headings = [re.sub(r"[^a-z]", "", ln.lower())[:14] for ln in lines[:12] if len(ln) < 60]
    sig_obj = {
        "pages": page_count,
        "line_bucket": len(lines) // 5,
        "head_pattern": headings[:6],
    }
    return hashlib.sha256(json.dumps(sig_obj, sort_keys=True).encode()).hexdigest()[:24]


def build_token_vector(norm_text: str) -> dict[str, float]:
    """Layer 5 lightweight term-frequency vector for cosine similarity (no heavy model downloads)."""
    tokens = re.findall(r"[a-z0-9]{3,}", norm_text)
    if not tokens:
        return {}
    counts = Counter(tokens)
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    return {k: round(v / norm, 5) for k, v in counts.most_common(120)}


_NON_DIGIT_RE = re.compile(r"[^\d]")


def cosine_similarity(v1: dict[str, float], v2: dict[str, float]) -> float:
    """Compute bounded dot-product cosine similarity between sparse L2-normalized term vectors."""
    if not v1 or not v2:
        return 0.0
    common = set(v1.keys()) & set(v2.keys())
    return round(sum(v1[k] * v2[k] for k in common), 4)


def hamming_distance_hex(h1: Optional[str], h2: Optional[str]) -> Optional[int]:
    """Return Hamming bit distance between two equal-length hex perceptual hashes."""
    if not h1 or not h2 or len(h1) != len(h2):
        return None
    try:
        x = int(h1, 16) ^ int(h2, 16)
        return bin(x).count("1")
    except ValueError:
        return None


def compute_and_store_fingerprint(document_id: int, sha256_hash: str, raw_text: str, page_count: int, perceptual_hash: Optional[str]) -> dict[str, Any]:
    """Compute multi-layer text/structural/TF-IDF fingerprints and persist them for matching."""
    norm = normalize_text(raw_text)
    norm_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()
    struct_sig = build_structure_signature(raw_text, page_count)
    vec = build_token_vector(norm)
    with get_db() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO document_fingerprints
                (document_id, sha256_hash, normalized_text_hash, perceptual_hash, structure_signature, token_vector_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (document_id, sha256_hash, norm_hash, perceptual_hash, struct_sig, json.dumps(vec), utc_now_iso()),
        )
    return {
        "sha256_hash": sha256_hash,
        "normalized_text_hash": norm_hash,
        "perceptual_hash": perceptual_hash,
        "structure_signature": struct_sig,
        "token_vector": vec,
        "normalized_text": norm,
    }


def _fast_text_similarity(norm_a: str, norm_b: str) -> float:
    """Short-circuit SequenceMatcher via quick_ratio() upper bound to avoid quadratic scans on unrelated text."""
    if not norm_a or not norm_b:
        return 0.0
    matcher = difflib.SequenceMatcher(None, norm_a[:4000], norm_b[:4000])
    quick = matcher.quick_ratio()
    if quick < 0.65:
        return round(quick, 4)
    return round(matcher.ratio(), 4)


def _evaluate_document_match(
    row: Any,
    *,
    sha256_hash: str,
    norm_text: str,
    token_vec: dict[str, float],
    structure_signature: str,
    perceptual_hash: Optional[str],
    fields_map: dict[str, str],
    offer_code: str,
    cand_name: str,
    company_name: str,
    ctc_digits: str,
    ctc_val: str,
) -> Optional[dict[str, Any]]:
    """Evaluate all 6 similarity and conflict layers against one prior stored document."""
    signals: list[str] = []
    classification = None
    severity = "info"

    other_vec = json.loads(row["token_vector_json"] or "{}")
    other_ctc = str(decrypt_field(row["annual_ctc_enc"]) or "")
    other_code = (row["offer_code"] or "").strip().lower()
    other_cand = (row["candidate_name"] or "").strip().lower()
    other_comp = (row["company_name"] or "").strip().lower()

    exact_file = row["sha256_hash"] == sha256_hash
    if exact_file:
        signals.append("Layer 1: Exact SHA-256 file hash match")

    text_sim = _fast_text_similarity(norm_text, row["normalized_text"] or "")
    if text_sim >= 0.72:
        signals.append(f"Layer 2: Normalized text similarity {text_sim:.0%}")

    struct_match = row["structure_signature"] == structure_signature
    if struct_match:
        signals.append("Layer 3: Matching document layout & section structure")

    p_dist = hamming_distance_hex(perceptual_hash, row["perceptual_hash"])
    if p_dist is not None and p_dist <= 10:
        signals.append(f"Layer 4: High visual similarity (dHash Hamming distance = {p_dist})")

    sem_sim = cosine_similarity(token_vec, other_vec)
    if sem_sim >= 0.70:
        signals.append(f"Layer 5: Semantic cosine similarity {sem_sim:.0%}")

    same_code = bool(offer_code and other_code and offer_code == other_code)
    distinct_codes = bool(offer_code and other_code and offer_code != other_code)
    same_cand = bool(cand_name and other_cand and cand_name == other_cand)
    same_comp = bool(company_name and other_comp and company_name == other_comp)
    other_ctc_digits = _NON_DIGIT_RE.sub("", other_ctc) if other_ctc else ""
    ctc_diff = bool(ctc_digits and other_ctc_digits and ctc_digits != other_ctc_digits)

    if exact_file:
        classification, severity = "exact_duplicate", "medium"
    elif same_code and not same_cand:
        classification, severity = "reused_offer_identifier", "high"
        signals.append(f"Layer 6: Offer ID '{fields_map.get('offer_code')}' already exists for another candidate ({row['candidate_name']})")
    elif (same_code or (same_cand and same_comp and not distinct_codes and text_sim >= 0.80)) and ctc_diff:
        classification, severity = "suspected_modification", "high"
        signals.append(f"Layer 6: Compensation conflict detected ('{ctc_val}' vs previously recorded '{other_ctc}') on matching offer/candidate")
    elif same_code and same_cand and not exact_file:
        classification, severity = "conflicting_offer_details", "medium"
        signals.append("Layer 6: Same Offer ID and candidate uploaded with modified file contents")
    elif same_comp and distinct_codes and (text_sim >= 0.65 or sem_sim >= 0.68 or struct_match):
        # CRITICAL BUSINESS RULE: Legitimate shared company template (distinct Offer IDs)
        classification, severity = "same_template", "info"
        signals.append("Business Rule: Same company template with unique Offer ID — NOT flagged as fraud.")
    elif text_sim >= 0.78 or sem_sim >= 0.78:
        classification, severity = "similar_document", "low"

    if not classification:
        return None

    return {
        "matched_document_id": row["doc_id"],
        "matched_offer_id": row["offer_id"],
        "matched_filename": row["original_filename"],
        "matched_offer_code": row["offer_code"],
        "matched_candidate": row["candidate_name"],
        "classification": classification,
        "severity": severity,
        "text_similarity": text_sim,
        "semantic_similarity": sem_sim,
        "visual_hamming_distance": p_dist,
        "signals": signals,
    }


def _evaluate_hr_issued_record(
    hr_row: Any,
    *,
    fields_map: dict[str, str],
    offer_code: str,
    cand_name: str,
    company_name: str,
    ctc_digits: str,
    ctc_val: str,
) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
    """Compare extracted candidate fields against an official HR-issued record."""
    hr_code = (hr_row["offer_code"] or "").strip().lower()
    hr_cand = (hr_row["candidate_name"] or "").strip().lower()
    hr_comp = (hr_row["company_name"] or "").strip().lower()
    hr_ctc = str(decrypt_field(hr_row["annual_ctc_enc"]) or "")
    hr_desig = (hr_row["designation"] or "").strip().lower()

    same_code = bool(offer_code and hr_code and offer_code == hr_code)
    same_cand = bool(cand_name and hr_cand and cand_name == hr_cand)
    same_comp = bool(company_name and hr_comp and company_name == hr_comp)
    hr_ctc_digits = _NON_DIGIT_RE.sub("", hr_ctc) if hr_ctc else ""
    ctc_diff = bool(ctc_digits and hr_ctc_digits and ctc_digits != hr_ctc_digits)
    desig_val = (fields_map.get("designation") or "").strip().lower()
    desig_diff = bool(desig_val and hr_desig and desig_val != hr_desig)

    matched_fields, mismatched_fields = [], []
    if same_code:
        matched_fields.append("offer_code")
    if same_cand:
        matched_fields.append("candidate_name")
    elif offer_code and same_code:
        mismatched_fields.append(f"candidate_name (uploaded: '{fields_map.get('candidate_name')}' vs issued: '{hr_row['candidate_name']}')")
    if same_comp:
        matched_fields.append("company_name")
    if ctc_diff:
        mismatched_fields.append(f"annual_ctc (uploaded: '{ctc_val}' vs issued: '{hr_ctc}')")
    elif ctc_val and hr_ctc:
        matched_fields.append("annual_ctc")
    if desig_diff:
        mismatched_fields.append(f"designation (uploaded: '{fields_map.get('designation')}' vs issued: '{hr_row['designation']}')")
    elif desig_val and hr_desig:
        matched_fields.append("designation")

    comparison = {
        "issued_offer_id": hr_row["offer_id"],
        "issued_offer_code": hr_row["offer_code"],
        "company_name": hr_row["company_name"],
        "matched_fields": matched_fields,
        "mismatched_fields": mismatched_fields,
    }

    match_entry: Optional[dict[str, Any]] = None
    if same_code and not same_cand:
        match_entry = {
            "matched_document_id": None,
            "matched_offer_id": hr_row["offer_id"],
            "matched_filename": f"HR Issued Record ({hr_row['offer_code']})",
            "matched_offer_code": hr_row["offer_code"],
            "matched_candidate": hr_row["candidate_name"],
            "classification": "reused_offer_identifier",
            "severity": "high",
            "text_similarity": 0.0,
            "semantic_similarity": 0.0,
            "visual_hamming_distance": None,
            "signals": [f"Company Record Check: Offer ID '{hr_row['offer_code']}' was officially issued to another candidate ({hr_row['candidate_name']})."],
        }
    elif ctc_diff or desig_diff:
        match_entry = {
            "matched_document_id": None,
            "matched_offer_id": hr_row["offer_id"],
            "matched_filename": f"HR Issued Record ({hr_row['offer_code']})",
            "matched_offer_code": hr_row["offer_code"],
            "matched_candidate": hr_row["candidate_name"],
            "classification": "suspected_modification",
            "severity": "high",
            "text_similarity": 0.0,
            "semantic_similarity": 0.0,
            "visual_hamming_distance": None,
            "signals": [f"Company Record Check: Extracted fields differ from official HR-issued record ({', '.join(mismatched_fields)})."],
        }
    return comparison, match_entry


def _resolve_overall_duplicate_status(matches: list[dict[str, Any]]) -> tuple[str, bool]:
    """Summarize prioritized duplicate classification and high-risk signal flag."""
    exact_flags = [m for m in matches if m["classification"] == "exact_duplicate"]
    high_flags = [m for m in matches if m["classification"] in ("suspected_modification", "reused_offer_identifier", "confirmed_issuer_mismatch")]
    template_only = [m for m in matches if m["classification"] == "same_template"]

    if exact_flags:
        dup_status = "exact_duplicate"
    elif high_flags:
        dup_status = high_flags[0]["classification"]
    elif any(m["classification"] == "conflicting_offer_details" for m in matches):
        dup_status = "conflicting_offer_details"
    elif template_only:
        dup_status = "same_template"
    elif matches:
        dup_status = "similar_document"
    else:
        dup_status = "no_duplicates_found"
    return dup_status, (len(high_flags) > 0 and len(exact_flags) == 0)


def run_duplicate_and_conflict_analysis(
    *,
    document_id: int,
    offer_id: int,
    sha256_hash: str,
    raw_text: str,
    page_count: int,
    perceptual_hash: Optional[str],
    fields_map: dict[str, str],
) -> dict[str, Any]:
    """
    Execute all 6 layers of duplicate & fraud detection against indexed candidate documents and HR records.
    CRITICAL RULE: Template similarity between two legitimate employees is classified as
    'same_template' and NEVER automatically labelled as fraud.
    """
    fp = compute_and_store_fingerprint(document_id, sha256_hash, raw_text, page_count, perceptual_hash)
    offer_code = (fields_map.get("offer_code") or "").strip().lower()
    cand_name = (fields_map.get("candidate_name") or "").strip().lower()
    company_name = (fields_map.get("company_name") or "").strip().lower()
    ctc_val = (fields_map.get("annual_ctc") or "").strip()
    ctc_digits = _NON_DIGIT_RE.sub("", ctc_val) if ctc_val else ""

    with get_db() as conn:
        others = conn.execute(
            """
            SELECT d.id AS doc_id, d.offer_id, d.original_filename, d.sha256_hash, d.normalized_text,
                   df.normalized_text_hash, df.perceptual_hash, df.structure_signature, df.token_vector_json,
                   o.offer_code, o.candidate_name, o.company_name, o.annual_ctc_enc, o.designation, o.overall_status
            FROM documents d
            LEFT JOIN document_fingerprints df ON df.document_id = d.id
            LEFT JOIN offers o ON o.id = d.offer_id
            WHERE d.id != ? AND (
                d.sha256_hash = ?
                OR (? != '' AND LOWER(o.offer_code) = ?)
                OR (? != '' AND LOWER(o.company_name) = ?)
                OR (? != '' AND LOWER(o.candidate_name) = ?)
                OR d.id IN (SELECT id FROM documents ORDER BY id DESC LIMIT 150)
            )
            """,
            (document_id, sha256_hash, offer_code, offer_code, company_name, company_name, cand_name, cand_name),
        ).fetchall()

        hr_issued_offers = conn.execute(
            """
            SELECT o.id AS offer_id, o.offer_code, o.candidate_name, o.candidate_email, o.company_name,
                   o.designation, o.annual_ctc_enc, o.base_salary_enc, o.joining_date, o.overall_status
            FROM offers o
            WHERE o.id != ? AND o.source_type = 'hr_issued' AND o.deleted_at IS NULL
              AND NOT EXISTS (SELECT 1 FROM documents d WHERE d.offer_id = o.id)
              AND (
                  (? != '' AND LOWER(o.offer_code) = ?)
                  OR (? != '' AND ? != '' AND LOWER(o.candidate_name) = ? AND LOWER(o.company_name) = ?)
              )
            """,
            (offer_id, offer_code, offer_code, cand_name, company_name, cand_name, company_name),
        ).fetchall()

    matches: list[dict[str, Any]] = []
    for row in others:
        found = _evaluate_document_match(
            row,
            sha256_hash=sha256_hash,
            norm_text=fp["normalized_text"],
            token_vec=fp["token_vector"],
            structure_signature=fp["structure_signature"],
            perceptual_hash=perceptual_hash,
            fields_map=fields_map,
            offer_code=offer_code,
            cand_name=cand_name,
            company_name=company_name,
            ctc_digits=ctc_digits,
            ctc_val=ctc_val,
        )
        if found:
            matches.append(found)

    company_record_comparisons: list[dict[str, Any]] = []
    for hr_row in hr_issued_offers:
        comp, hr_match = _evaluate_hr_issued_record(
            hr_row,
            fields_map=fields_map,
            offer_code=offer_code,
            cand_name=cand_name,
            company_name=company_name,
            ctc_digits=ctc_digits,
            ctc_val=ctc_val,
        )
        company_record_comparisons.append(comp)
        if hr_match:
            matches.append(hr_match)

    dup_status, has_high_risk = _resolve_overall_duplicate_status(matches)
    return {
        "duplicate_detection_status": dup_status,
        "matches": matches,
        "company_record_comparisons": company_record_comparisons,
        "has_high_risk_signal": has_high_risk,
    }


def compare_two_documents(doc_a_id: int, doc_b_id: int) -> dict[str, Any]:
    """Generate a structured field + line-level diff between two documents for investigators/UI."""
    with get_db() as conn:
        a = conn.execute(
            """
            SELECT d.*, df.perceptual_hash, df.token_vector_json, o.offer_code, o.candidate_name,
                   o.company_name, o.designation, o.annual_ctc_enc, o.base_salary_enc, o.issue_date, o.joining_date
            FROM documents d
            LEFT JOIN document_fingerprints df ON df.document_id = d.id
            LEFT JOIN offers o ON o.id = d.offer_id
            WHERE d.id = ?
            """,
            (doc_a_id,),
        ).fetchone()
        b = conn.execute(
            """
            SELECT d.*, df.perceptual_hash, df.token_vector_json, o.offer_code, o.candidate_name,
                   o.company_name, o.designation, o.annual_ctc_enc, o.base_salary_enc, o.issue_date, o.joining_date
            FROM documents d
            LEFT JOIN document_fingerprints df ON df.document_id = d.id
            LEFT JOIN offers o ON o.id = d.offer_id
            WHERE d.id = ?
            """,
            (doc_b_id,),
        ).fetchone()

    if not a or not b:
        return {"error": "One or both documents not found."}

    lines_a = (a["raw_text"] or "").splitlines()
    lines_b = (b["raw_text"] or "").splitlines()
    diff_lines = list(difflib.unified_diff(lines_a, lines_b, fromfile=a["original_filename"], tofile=b["original_filename"], lineterm=""))

    fields_a = {
        "company_name": a["company_name"],
        "candidate_name": a["candidate_name"],
        "offer_code": a["offer_code"],
        "designation": a["designation"],
        "annual_ctc": decrypt_field(a["annual_ctc_enc"]),
        "base_salary": decrypt_field(a["base_salary_enc"]),
        "issue_date": a["issue_date"],
        "joining_date": a["joining_date"],
    }
    fields_b = {
        "company_name": b["company_name"],
        "candidate_name": b["candidate_name"],
        "offer_code": b["offer_code"],
        "designation": b["designation"],
        "annual_ctc": decrypt_field(b["annual_ctc_enc"]),
        "base_salary": decrypt_field(b["base_salary_enc"]),
        "issue_date": b["issue_date"],
        "joining_date": b["joining_date"],
    }

    field_diffs = []
    for k in fields_a:
        field_diffs.append({
            "field": k,
            "doc_a": fields_a[k],
            "doc_b": fields_b[k],
            "changed": str(fields_a[k] or "") != str(fields_b[k] or ""),
        })

    text_sim = round(
        difflib.SequenceMatcher(None, (a["normalized_text"] or "")[:4000], (b["normalized_text"] or "")[:4000]).ratio(),
        4,
    )
    sem_sim = cosine_similarity(
        json.loads(a["token_vector_json"] or "{}"),
        json.loads(b["token_vector_json"] or "{}"),
    )
    p_dist = hamming_distance_hex(a["perceptual_hash"], b["perceptual_hash"])

    return {
        "doc_a": {"id": a["id"], "filename": a["original_filename"], "sha256": a["sha256_hash"], "offer_id": a["offer_id"]},
        "doc_b": {"id": b["id"], "filename": b["original_filename"], "sha256": b["sha256_hash"], "offer_id": b["offer_id"]},
        "exact_hash_match": a["sha256_hash"] == b["sha256_hash"],
        "text_similarity": text_sim,
        "semantic_similarity": sem_sim,
        "visual_hamming_distance": p_dist,
        "field_comparisons": field_diffs,
        "unified_diff": diff_lines[:200],
    }

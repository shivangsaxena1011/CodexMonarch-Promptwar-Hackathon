"""Module A: Intelligent Offer Verification Engine (upload security, OCR, PDF parsing, field extraction, anomaly detection)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import numpy as np
import pdfplumber
import pytesseract
from PIL import Image, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from app.core.config import (
    ALLOWED_EXTENSIONS,
    ALLOWED_MIME_TYPES,
    MAX_UPLOAD_BYTES,
    QUARANTINE_DIR,
    UPLOAD_DIR,
)

_HAS_PDFTOPPM = shutil.which("pdftoppm") is not None
_HAS_TESSERACT = shutil.which("tesseract") is not None

# Malware / dangerous payload signatures (EICAR test string, active PDF JS/Launch actions, script tags)
SUSPICIOUS_SIGNATURES = [
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    b"/JavaScript",
    b"/JS ",
    b"/Launch",
    b"/OpenAction",
    b"<script",
    b"MZ\x90\x00",  # PE executable header
    b"\x7fELF",    # ELF executable header
]


def sanitize_filename(name: str) -> str:
    """Sanitize and normalize user-provided filename against path traversal attacks."""
    base = os.path.basename(name or "document.pdf")
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return cleaned[:120] or "document.pdf"


def detect_magic_mime(data: bytes) -> str:
    """Inspect magic header bytes to ascertain true document or image MIME type."""
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    return "application/octet-stream"


def validate_and_scan_upload(filename: str, declared_mime: Optional[str], data: bytes) -> dict[str, Any]:
    """Validate file size, extension, actual magic bytes, and scan for malicious payloads."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    sha256 = hashlib.sha256(data).hexdigest()

    if not data or len(data) == 0:
        return {"ok": False, "quarantine": False, "reason": "Uploaded file is empty.", "sha256": sha256}

    if len(data) > MAX_UPLOAD_BYTES:
        return {
            "ok": False,
            "quarantine": False,
            "reason": f"File exceeds maximum allowed size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.",
            "sha256": sha256,
        }

    if ext not in ALLOWED_EXTENSIONS:
        return {
            "ok": False,
            "quarantine": True,
            "reason": f"Unsupported file extension '{ext}'. Only PDF, PNG, and JPG/JPEG are allowed.",
            "sha256": sha256,
        }

    actual_mime = detect_magic_mime(data)
    if actual_mime not in ALLOWED_MIME_TYPES:
        return {
            "ok": False,
            "quarantine": True,
            "reason": f"File content signature ({actual_mime}) does not match an allowed document format.",
            "sha256": sha256,
        }

    expected_mime_for_ext = {
        ".pdf": "application/pdf",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
    }[ext]
    if actual_mime != expected_mime_for_ext:
        return {
            "ok": False,
            "quarantine": True,
            "reason": f"Extension '{ext}' mismatches actual file content ({actual_mime}).",
            "sha256": sha256,
        }

    # Malware / active content heuristic scan
    lower_sample = data[:512_000]
    for sig in SUSPICIOUS_SIGNATURES:
        if sig in lower_sample:
            q_name = f"quarantine_{uuid.uuid4().hex}_{safe_name}"
            q_path = QUARANTINE_DIR / q_name
            q_path.write_bytes(data)
            return {
                "ok": False,
                "quarantine": True,
                "quarantine_path": str(q_path),
                "reason": "Suspicious or executable payload detected by upload security scanner. File quarantined.",
                "sha256": sha256,
            }

    return {
        "ok": True,
        "quarantine": False,
        "safe_name": safe_name,
        "actual_mime": actual_mime,
        "file_size": len(data),
        "sha256": sha256,
    }


def store_private_file(safe_name: str, data: bytes) -> tuple[str, Path]:
    """Store upload in isolated non-served private storage directory under a secure UUID prefix."""
    stored = f"{uuid.uuid4().hex}_{safe_name}"
    dest = UPLOAD_DIR / stored
    dest.write_bytes(data)
    return stored, dest


def compute_dhash(img: Image.Image, hash_size: int = 8) -> str:
    """Compute a 64-bit difference perceptual hash (dHash) using Pillow + NumPy."""
    gray = img.convert("L").resize((hash_size + 1, hash_size), Image.Resampling.LANCZOS)
    pixels = np.asarray(gray, dtype=np.int16)
    diff = pixels[:, 1:] > pixels[:, :-1]
    bits = "".join("1" if b else "0" for b in diff.flatten())
    return f"{int(bits, 2):016x}"


def extract_document_content(file_path: Path, mime_type: str) -> dict[str, Any]:
    """Extract text, metadata, cryptographic signature info, page count, and perceptual hash."""
    raw_text = ""
    extraction_method = "pdf_text"
    page_count = 1
    metadata: dict[str, Any] = {}
    perceptual_hash: Optional[str] = None
    has_crypto_sig = False
    crypto_sig_valid = False
    crypto_sig_note = "No cryptographic PDF digital signature detected."

    if mime_type == "application/pdf":
        # 1. Read PDF metadata & check for actual PDF /Sig /ByteRange fields
        try:
            reader = PdfReader(str(file_path))
            page_count = len(reader.pages)
            if reader.metadata:
                for k, v in reader.metadata.items():
                    metadata[str(k).lstrip("/")] = str(v)
            raw_bytes = file_path.read_bytes()
            if b"/ByteRange" in raw_bytes and b"/Type /Sig" in raw_bytes:
                has_crypto_sig = True
                # Without a trusted CA chain bundled, note presence honestly
                crypto_sig_note = "Embedded PDF signature dictionary detected; certificate chain requires external CA validation."
        except (PdfReadError, OSError, ValueError) as exc:
            metadata["pdf_parse_warning"] = str(exc)

        # 2. Extract text with pdfplumber
        try:
            with pdfplumber.open(str(file_path)) as pdf:
                page_count = len(pdf.pages)
                texts = [(p.extract_text() or "") for p in pdf.pages]
                raw_text = "\n".join(texts).strip()
        except (OSError, ValueError, TypeError) as exc:
            metadata["pdf_extract_warning"] = str(exc)
            raw_text = ""

        # 3. Render page 1 with pdftoppm for perceptual hash and OCR fallback if utility is available
        if _HAS_PDFTOPPM:
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    out_prefix = str(Path(tmpdir) / "page")
                    subprocess.run(
                        ["pdftoppm", "-png", "-f", "1", "-l", "1", "-r", "150", str(file_path), out_prefix],
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=20,
                    )
                    pngs = sorted(Path(tmpdir).glob("page*.png"))
                    if pngs:
                        with Image.open(pngs[0]) as im:
                            perceptual_hash = compute_dhash(im)
                            if len(raw_text) < 40 and _HAS_TESSERACT:
                                ocr_text = pytesseract.image_to_string(im).strip()
                                if ocr_text:
                                    raw_text = ocr_text
                                    extraction_method = "ocr_tesseract"
            except (subprocess.SubprocessError, OSError, ValueError) as exc:
                metadata["render_warning"] = str(exc)
        elif raw_text:
            perceptual_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()[:16]

    else:
        # PNG / JPEG image OCR
        extraction_method = "ocr_tesseract"
        try:
            with Image.open(file_path) as im:
                metadata["dimensions"] = f"{im.width}x{im.height}"
                metadata["format"] = im.format or mime_type
                perceptual_hash = compute_dhash(im)
                if _HAS_TESSERACT:
                    try:
                        raw_text = pytesseract.image_to_string(im).strip()
                    except (pytesseract.TesseractError, OSError, RuntimeError) as exc:
                        metadata["ocr_error"] = str(exc)
                        raw_text = ""
                else:
                    metadata["ocr_warning"] = "Tesseract binary not installed on host."
        except (UnidentifiedImageError, OSError, ValueError) as exc:
            metadata["image_parse_error"] = str(exc)
            raw_text = ""

    return {
        "raw_text": raw_text,
        "page_count": page_count,
        "extraction_method": extraction_method,
        "metadata": metadata,
        "perceptual_hash": perceptual_hash,
        "has_crypto_sig": has_crypto_sig,
        "crypto_sig_valid": crypto_sig_valid,
        "crypto_sig_note": crypto_sig_note,
    }


def _parse_money(val: Optional[str]) -> Optional[float]:
    if not val:
        return None
    cleaned = re.sub(r"[^\d.]", "", val.replace(",", ""))
    if not cleaned:
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def extract_structured_fields(raw_text: str) -> list[dict[str, Any]]:
    """Deterministically extract all 17 structured offer fields with confidence scores."""
    text = raw_text or ""

    patterns: list[tuple[str, list[str], float]] = [
        ("company_name", [r"(?:Company|Organization|Employer)\s*[:\-]\s*(.+)", r"^([A-Z][A-Za-z0-9 &.,'-]{3,55}(?:Technologies|Systems|Innovations|Solutions|Labs|Inc\.|Ltd\.|Pvt\. Ltd\.))"], 0.90),
        ("candidate_name", [r"(?:Candidate Name|Candidate|Dear)\s*[:\-]?\s*([A-Z][A-Za-z .'-]{2,50}?)(?:,|\n|$)"], 0.92),
        ("candidate_email", [r"(?:Candidate Email|Email)\s*[:\-]\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"], 0.95),
        ("designation", [r"(?:Job Designation|Designation|Position|Role|Title)\s*[:\-]\s*(.+)"], 0.91),
        ("department", [r"(?:Department|Division|Team)\s*[:\-]\s*(.+)"], 0.88),
        ("work_location", [r"(?:Work Location|Location|Office)\s*[:\-]\s*(.+)"], 0.88),
        ("offer_code", [r"(?:Offer ID|Offer Reference|Reference No\.?|Ref)\s*[:\-]\s*([A-Z0-9][A-Z0-9\-_/]{3,35})"], 0.94),
        ("issue_date", [r"(?:Issue Date|Date of Issue|Offer Date)\s*[:\-]\s*(\d{4}-\d{2}-\d{2}|\d{1,2}\s+[A-Za-z]+\s+\d{4}|[A-Za-z]+\s+\d{1,2},?\s+\d{4})"], 0.90),
        ("joining_date", [r"(?:Joining Date|Start Date|Date of Joining)\s*[:\-]\s*(\d{4}-\d{2}-\d{2}|\d{1,2}\s+[A-Za-z]+\s+\d{4}|[A-Za-z]+\s+\d{1,2},?\s+\d{4})"], 0.90),
        ("annual_ctc", [r"(?:Annual CTC|Total CTC|Total Annual Compensation)\s*[:\-]\s*([₹$€£]?\s?[\d,]+(?:\.\d{1,2})?(?:\s*(?:INR|USD|LPA))?)"], 0.93),
        ("base_salary", [r"(?:Base Salary|Fixed Pay|Fixed Salary|Annual Base)\s*[:\-]\s*([₹$€£]?\s?[\d,]+(?:\.\d{1,2})?(?:\s*(?:INR|USD))?)"], 0.92),
        ("variable_comp", [r"(?:Variable Compensation|Variable Pay|Performance Bonus)\s*[:\-]\s*([₹$€£]?\s?[\d,]+(?:\.\d{1,2})?(?:\s*(?:INR|USD))?)"], 0.90),
        ("joining_bonus", [r"(?:Joining Bonus|Sign[- ]on Bonus)\s*[:\-]\s*([₹$€£]?\s?[\d,]+(?:\.\d{1,2})?(?:\s*(?:INR|USD))?)"], 0.90),
        ("benefits_text", [r"(?:Benefits|Perks)\s*[:\-]\s*(.+)"], 0.84),
        ("signatory_name", [r"(?:Authorized Signatory|Signatory Name|Signed by)\s*[:\-]\s*(.+)"], 0.88),
        ("signatory_designation", [r"(?:Signatory Designation|Signatory Title)\s*[:\-]\s*(.+)"], 0.86),
        ("company_contact", [r"(?:Company Contact|HR Contact|Verification Contact)\s*[:\-]\s*(.+)"], 0.87),
    ]

    results: list[dict[str, Any]] = []
    for field_name, regex_list, base_conf in patterns:
        found = None
        for idx, pat in enumerate(regex_list):
            m = re.search(pat, text, flags=re.IGNORECASE | re.MULTILINE)
            if m:
                val = m.group(1).strip().strip(".,; ")
                if val:
                    found = val
                    conf = round(max(0.55, base_conf - idx * 0.08), 2)
                    results.append({
                        "field_name": field_name,
                        "extracted_value": found,
                        "confidence": conf,
                        "extraction_source": "deterministic_regex",
                    })
                    break
        if not found:
            results.append({
                "field_name": field_name,
                "extracted_value": "",
                "confidence": 0.0,
                "extraction_source": "not_found",
            })
    return results


def _parse_date(date_str: Optional[str]) -> Optional[datetime]:
    if not date_str:
        return None
    for fmt in ("%Y-%m-%d", "%d %B %Y", "%B %d, %Y", "%d %b %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(date_str.strip(), fmt)
        except ValueError:
            continue
    return None


def analyze_offer_anomalies(
    fields_map: dict[str, str],
    metadata: dict[str, Any],
    has_crypto_sig: bool,
    candidate_user_name: Optional[str] = None,
) -> dict[str, Any]:
    """Run deterministic integrity, date, compensation math, and metadata anomaly checks."""
    anomalies: list[dict[str, str]] = []

    required = ["company_name", "candidate_name", "designation", "offer_code", "issue_date", "annual_ctc"]
    missing = [f for f in required if not (fields_map.get(f) or "").strip()]
    if missing:
        anomalies.append({
            "code": "missing_required_fields",
            "severity": "medium",
            "message": f"Missing required offer information: {', '.join(missing)}.",
        })

    # Date consistency
    issue_dt = _parse_date(fields_map.get("issue_date"))
    join_dt = _parse_date(fields_map.get("joining_date"))
    if issue_dt and join_dt:
        if join_dt < issue_dt:
            anomalies.append({
                "code": "unusual_dates",
                "severity": "high",
                "message": "Joining date precedes the offer issue date.",
            })
        elif (join_dt - issue_dt).days > 540:
            anomalies.append({
                "code": "unusual_dates",
                "severity": "low",
                "message": "Joining date is more than 18 months after issue date.",
            })

    # Compensation math consistency
    ctc = _parse_money(fields_map.get("annual_ctc"))
    base = _parse_money(fields_map.get("base_salary"))
    var = _parse_money(fields_map.get("variable_comp")) or 0.0
    bonus = _parse_money(fields_map.get("joining_bonus")) or 0.0
    if ctc is not None and base is not None:
        component_sum = base + var + bonus
        if base > ctc * 1.01:
            anomalies.append({
                "code": "inconsistent_compensation",
                "severity": "high",
                "message": f"Base salary ({base:,.0f}) exceeds Annual CTC ({ctc:,.0f}).",
            })
        elif abs(component_sum - ctc) > max(5000.0, ctc * 0.15):
            anomalies.append({
                "code": "inconsistent_compensation",
                "severity": "medium",
                "message": f"Compensation breakdown sum ({component_sum:,.0f}) differs significantly from stated Annual CTC ({ctc:,.0f}).",
            })

    # Candidate name mismatch check against authenticated uploader
    if candidate_user_name and fields_map.get("candidate_name"):
        u_tokens = set(re.findall(r"[a-z]+", candidate_user_name.lower()))
        d_tokens = set(re.findall(r"[a-z]+", fields_map["candidate_name"].lower()))
        if u_tokens and d_tokens and not (u_tokens & d_tokens):
            anomalies.append({
                "code": "candidate_name_mismatch",
                "severity": "medium",
                "message": f"Document candidate name '{fields_map['candidate_name']}' does not match account name '{candidate_user_name}'.",
            })

    # PDF Metadata inspection (informational — NEVER proof of fraud by itself)
    producer = (metadata.get("Producer") or "").lower()
    creator = (metadata.get("Creator") or "").lower()
    suspicious_editors = ["photoshop", "gimp", "canva", "ilovepdf", "sejda", "smallpdf", "pdfescape"]
    if any(ed in producer or ed in creator for ed in suspicious_editors):
        anomalies.append({
            "code": "unusual_pdf_metadata",
            "severity": "low",
            "message": f"PDF metadata indicates consumer editing tool (Creator: {metadata.get('Creator')}, Producer: {metadata.get('Producer')}). Note: metadata alone is not proof of fraud.",
        })

    # Digital signature status
    sig_status = "embedded_unverified_ca" if has_crypto_sig else "missing_digital_signature"
    if not has_crypto_sig:
        anomalies.append({
            "code": "missing_digital_signature",
            "severity": "info",
            "message": "Document does not contain a cryptographic PDF digital signature. Scanned signature images are not treated as valid digital signatures.",
        })

    high_count = sum(1 for a in anomalies if a["severity"] == "high")
    med_count = sum(1 for a in anomalies if a["severity"] == "medium")
    if high_count > 0:
        integrity_status = "anomalies_detected"
    elif med_count > 0:
        integrity_status = "review_recommended"
    else:
        integrity_status = "checks_passed_unverified_issuer"

    return {
        "document_integrity_status": integrity_status,
        "digital_signature_status": sig_status,
        "anomalies": anomalies,
    }

"""Module D: Cryptographically Verifiable Offer Credentials (Ed25519 signing, canonical JSON, QR, revocation)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.core.config import KEYS_DIR, PUBLIC_BASE_URL
from app.core.database import get_db
from app.core.qr_generator import generate_qr_svg
from app.core.security import utc_now_iso


def _get_or_create_signing_key() -> Ed25519PrivateKey:
    key_path = KEYS_DIR / "ed25519_private.pem"
    if key_path.exists():
        return serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path.write_bytes(pem)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return priv


def canonical_json(obj: dict[str, Any]) -> bytes:
    """Serialize dictionary to deterministic UTF-8 bytes with sorted keys for cryptographic signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def issue_verifiable_credential(
    *,
    offer_id: int,
    organization_id: int,
    attestation_id: Optional[int],
    actor_id: int,
    valid_days: int = 180,
    replaces_credential_uid: Optional[str] = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a privacy-preserving Verifiable Offer Credential (zero salary/PII in public claims)."""
    with get_db() as conn:
        offer = conn.execute("SELECT * FROM offers WHERE id = ?", (offer_id,)).fetchone()
        org = conn.execute("SELECT * FROM organizations WHERE id = ?", (organization_id,)).fetchone()
        if not offer or not org:
            raise ValueError("Offer or organization not found.")

        cred_uid = f"ot-vc-{uuid.uuid4().hex[:16]}"
        issued_at = utc_now_iso()
        expires_at = (datetime.now(timezone.utc) + timedelta(days=valid_days)).replace(microsecond=0).isoformat()
        issuer_did = f"did:web:{org['email_domain']}"

        # W3C Verifiable Credentials Data Model 2.0-aligned structure (no salary or candidate contact PII)
        payload = {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": f"urn:offertrust:credential:{cred_uid}",
            "type": ["VerifiableCredential", "OfferIssuanceCredential"],
            "issuer": {
                "id": issuer_did,
                "name": org["name"],
                "legalEntityName": org["legal_entity_name"],
                "verificationStatus": org["verification_status"],
            },
            "validFrom": issued_at,
            "validUntil": expires_at,
            "credentialSubject": {
                "offerReference": offer["offer_code"],
                "designation": offer["designation"],
                "department": offer["department"] or "General",
                "issueDate": offer["issue_date"],
                "issuanceConfirmed": True,
                "demoData": bool(offer["is_demo"]),
            },
        }

        c_bytes = canonical_json(payload)
        c_hash = hashlib.sha256(c_bytes).hexdigest()

        priv = _get_or_create_signing_key()
        sig = priv.sign(c_bytes)
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        sig_b64 = base64.b64encode(sig).decode("utf-8")
        pub_b64 = base64.b64encode(pub_raw).decode("utf-8")

        if replaces_credential_uid:
            old = conn.execute("SELECT id FROM credentials WHERE credential_uid = ?", (replaces_credential_uid,)).fetchone()
            if old:
                conn.execute(
                    "UPDATE credential_status SET status = 'superseded', updated_by = ?, updated_at = ? WHERE credential_id = ?",
                    (actor_id, issued_at, old["id"]),
                )

        cur = conn.execute(
            """
            INSERT INTO credentials
                (credential_uid, offer_id, organization_id, attestation_id, issuer_did,
                 payload_json, canonical_hash, signature_b64, public_key_b64, algorithm,
                 issued_at, expires_at, replaces_credential_uid)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Ed25519', ?, ?, ?)
            """,
            (
                cred_uid,
                offer_id,
                organization_id,
                attestation_id,
                issuer_did,
                c_bytes.decode("utf-8"),
                c_hash,
                sig_b64,
                pub_b64,
                issued_at,
                expires_at,
                replaces_credential_uid,
            ),
        )
        cred_id = cur.lastrowid
        conn.execute(
            """
            INSERT INTO credential_status (credential_id, status, updated_by, updated_at)
            VALUES (?, 'active', ?, ?)
            """,
            (cred_id, actor_id, issued_at),
        )

    verify_url = f"{PUBLIC_BASE_URL}/#/verify/{cred_uid}"
    return {
        "id": cred_id,
        "credential_uid": cred_uid,
        "offer_id": offer_id,
        "issuer_did": issuer_did,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "canonical_hash": c_hash,
        "signature_b64": sig_b64,
        "public_key_b64": pub_b64,
        "verify_url": verify_url,
        "qr_svg": generate_qr_svg(verify_url),
        "payload": payload,
    }


def verify_credential_signature(payload_json_str: str, signature_b64: str, public_key_b64: str) -> bool:
    """Cryptographically verify an Ed25519 signature over canonical JSON bytes."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        sig = base64.b64decode(signature_b64)
        pub.verify(sig, payload_json_str.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def verify_credential_public(credential_uid: str) -> Optional[dict[str, Any]]:
    """Public QR/URL verification: checks Ed25519 signature, expiration, and revocation without exposing private salary/PII."""
    with get_db() as conn:
        row = conn.execute(
            """
            SELECT c.*, cs.status AS stored_status, cs.revocation_reason, cs.updated_at AS status_updated_at,
                   o.name AS org_name, o.verification_status AS org_verification_status
            FROM credentials c
            JOIN credential_status cs ON cs.credential_id = c.id
            JOIN organizations o ON o.id = c.organization_id
            WHERE c.credential_uid = ?
            """,
            (credential_uid,),
        ).fetchone()

    if not row:
        return None

    sig_valid = verify_credential_signature(row["payload_json"], row["signature_b64"], row["public_key_b64"])
    now_iso = utc_now_iso()
    effective_status = row["stored_status"]
    if effective_status == "active" and row["expires_at"] < now_iso:
        effective_status = "expired"

    payload = json.loads(row["payload_json"])
    verify_url = f"{PUBLIC_BASE_URL}/#/verify/{credential_uid}"
    return {
        "credential_uid": credential_uid,
        "signature_valid": sig_valid,
        "current_status": effective_status if sig_valid else "tampered_invalid_signature",
        "revocation_reason": row["revocation_reason"],
        "issuer_organization": row["org_name"],
        "issuer_did": row["issuer_did"],
        "organization_verification_status": row["org_verification_status"],
        "offer_reference": payload.get("credentialSubject", {}).get("offerReference"),
        "designation": payload.get("credentialSubject", {}).get("designation"),
        "issuance_confirmed": bool(sig_valid and effective_status == "active"),
        "issued_at": row["issued_at"],
        "expires_at": row["expires_at"],
        "verified_at": now_iso,
        "algorithm": row["algorithm"],
        "canonical_hash": row["canonical_hash"],
        "verify_url": verify_url,
        "qr_svg": generate_qr_svg(verify_url),
        "privacy_notice": "Compensation figures and candidate personal contact details are strictly excluded from public verification.",
    }

import base64
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.hash_manager import calculate_sha256_hex
from backend.key_manager import BASE_DIR, get_cipher
from backend.signature_manager import (
    ALGORITHMS,
    generate_ephemeral_keypair,
    sign_with_key,
    validate_algorithm,
    verify,
)


CA_DIR = BASE_DIR / "keys" / "ca"
ISSUER_NAME = "CA-PQC-UNS-INFORMATIKA"


def canonical_json_bytes(data: dict) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _ca_paths(algorithm: str) -> tuple[Path, Path]:
    CA_DIR.mkdir(parents=True, exist_ok=True)
    return CA_DIR / f"ca_{algorithm}.pub", CA_DIR / f"ca_{algorithm}.key"


def ensure_ca_keypair(algorithm: str = "ML-DSA-65") -> tuple[bytes, bytes]:
    validate_algorithm(algorithm)
    pub_path, priv_path = _ca_paths(algorithm)
    cipher = get_cipher()

    if pub_path.is_file() and priv_path.is_file():
        public_key = pub_path.read_bytes()
        private_key = cipher.decrypt(priv_path.read_bytes())
        return public_key, private_key

    public_key, private_key = generate_ephemeral_keypair(algorithm)
    pub_path.write_bytes(public_key)
    priv_path.write_bytes(cipher.encrypt(private_key))
    return public_key, private_key


def get_ca_status() -> dict:
    status = {}
    for alg in ALGORITHMS:
        pub_path, priv_path = _ca_paths(alg)
        exists = pub_path.is_file() and priv_path.is_file()
        status[alg] = {
            "initialized": exists,
            "public_key_bytes": pub_path.stat().st_size if exists else None,
        }
    return status


def issue_certificate(
    nama: str,
    nim: str,
    algorithm: str = "ML-DSA-65",
    issuer_algorithm: str | None = None,
    valid_days: int = 365,
) -> dict:
    nama_clean = (nama or "").strip()
    nim_clean = (nim or "").strip()

    if not nama_clean or not nim_clean:
        raise ValueError("Nama dan NIM wajib diisi.")

    validate_algorithm(algorithm)
    ca_alg = issuer_algorithm or algorithm
    validate_algorithm(ca_alg)

    start = time.perf_counter()

    ca_pub, ca_priv = ensure_ca_keypair(ca_alg)
    subject_pub, subject_priv = generate_ephemeral_keypair(algorithm)

    now = datetime.now(timezone.utc)
    valid_until = now + timedelta(days=valid_days)

    certificate_data = {
        "serial_number": f"PQC-{now.strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}",
        "subject": {
            "nama": nama_clean,
            "nim": nim_clean,
        },
        "subject_algorithm": algorithm,
        "subject_public_key_b64": base64.b64encode(subject_pub).decode("ascii"),
        "subject_public_key_bytes": len(subject_pub),
        "issuer": ISSUER_NAME,
        "issuer_algorithm": ca_alg,
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "valid_until": valid_until.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    payload_bytes = canonical_json_bytes(certificate_data)
    cert_sha256 = calculate_sha256_hex(payload_bytes)
    issuer_signature = sign_with_key(payload_bytes, ca_priv, ca_alg)

    certificate = {
        "certificate_data": certificate_data,
        "certificate_sha256": cert_sha256,
        "issuer_public_key_b64": base64.b64encode(ca_pub).decode("ascii"),
        "issuer_signature_b64": base64.b64encode(issuer_signature).decode("ascii"),
        "issuer_signature_bytes": len(issuer_signature),
    }

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    cert_json_bytes = len(json.dumps(certificate, indent=2, ensure_ascii=False).encode("utf-8"))

    return {
        "certificate": certificate,
        "subject_private_key_b64": base64.b64encode(subject_priv).decode("ascii"),
        "subject_public_key_bytes": len(subject_pub),
        "issuer_signature_bytes": len(issuer_signature),
        "cert_size_bytes": cert_json_bytes,
        "issue_ms": elapsed_ms,
    }


def verify_certificate(cert: dict, verify_against_local_ca: bool = True) -> dict:
    start = time.perf_counter()
    checks = {
        "structure": False,
        "hash_match": False,
        "ca_trusted": False,
        "signature_valid": False,
        "not_expired": False,
    }

    if not isinstance(cert, dict):
        return {
            "valid": False,
            "checks": checks,
            "reason": "Format sertifikat bukan objek JSON yang valid.",
            "verify_ms": round((time.perf_counter() - start) * 1000, 2),
        }

    cert_data = cert.get("certificate_data")
    sig_b64 = cert.get("issuer_signature_b64")
    recorded_sha256 = cert.get("certificate_sha256", "")
    issuer_pub_b64 = cert.get("issuer_public_key_b64", "")

    if not isinstance(cert_data, dict) or not sig_b64 or not issuer_pub_b64:
        return {
            "valid": False,
            "checks": checks,
            "reason": "Field wajib sertifikat tidak lengkap.",
            "verify_ms": round((time.perf_counter() - start) * 1000, 2),
        }

    subject = cert_data.get("subject", {})
    issuer_alg = cert_data.get("issuer_algorithm")
    subject_alg = cert_data.get("subject_algorithm")
    valid_until_str = cert_data.get("valid_until")

    if (
        not isinstance(subject, dict)
        or not subject.get("nama")
        or not subject.get("nim")
        or issuer_alg not in ALGORITHMS
        or subject_alg not in ALGORITHMS
        or not cert_data.get("subject_public_key_b64")
    ):
        return {
            "valid": False,
            "checks": checks,
            "reason": "Struktur data subjek atau algoritma sertifikat tidak valid.",
            "verify_ms": round((time.perf_counter() - start) * 1000, 2),
        }

    checks["structure"] = True

    try:
        signature_bytes = base64.b64decode(sig_b64, validate=True)
        embedded_ca_pub = base64.b64decode(issuer_pub_b64, validate=True)
        base64.b64decode(cert_data["subject_public_key_b64"], validate=True)
    except Exception:
        return {
            "valid": False,
            "checks": checks,
            "reason": "Encoding Base64 pada kunci atau tanda tangan sertifikat rusak.",
            "verify_ms": round((time.perf_counter() - start) * 1000, 2),
        }

    payload_bytes = canonical_json_bytes(cert_data)
    computed_sha256 = calculate_sha256_hex(payload_bytes)
    checks["hash_match"] = computed_sha256 == recorded_sha256

    if verify_against_local_ca:
        local_ca_pub, _ = ensure_ca_keypair(issuer_alg)
        checks["ca_trusted"] = embedded_ca_pub == local_ca_pub
        verify_pub = local_ca_pub
    else:
        checks["ca_trusted"] = True
        verify_pub = embedded_ca_pub

    checks["signature_valid"] = verify(
        payload_bytes,
        signature_bytes,
        issuer_alg,
        public_key=verify_pub,
    )

    try:
        valid_until = datetime.strptime(valid_until_str, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
        checks["not_expired"] = datetime.now(timezone.utc) <= valid_until
    except Exception:
        checks["not_expired"] = False

    is_valid = all(checks.values())
    if is_valid:
        reason = "Sertifikat identitas sah dan tanda tangan CA terverifikasi."
    elif not checks["ca_trusted"]:
        reason = "Kunci publik penerbit (CA) tidak cocok dengan CA tepercaya."
    elif not checks["signature_valid"] or not checks["hash_match"]:
        reason = "Data sertifikat telah berubah atau tanda tangan CA tidak valid."
    elif not checks["not_expired"]:
        reason = "Masa berlaku sertifikat telah habis."
    else:
        reason = "Verifikasi sertifikat gagal."

    return {
        "valid": is_valid,
        "checks": checks,
        "computed_sha256": computed_sha256,
        "recorded_sha256": recorded_sha256,
        "serial_number": cert_data.get("serial_number"),
        "subject": subject,
        "subject_algorithm": subject_alg,
        "issuer": cert_data.get("issuer"),
        "issuer_algorithm": issuer_alg,
        "issued_at": cert_data.get("issued_at"),
        "valid_until": valid_until_str,
        "reason": reason,
        "verify_ms": round((time.perf_counter() - start) * 1000, 2),
    }


def verify_document_with_certificate(
    document: bytes,
    signature: bytes,
    cert: dict,
    verify_against_local_ca: bool = True,
) -> dict:
    start = time.perf_counter()
    cert_result = verify_certificate(cert, verify_against_local_ca=verify_against_local_ca)
    doc_sha256 = calculate_sha256_hex(document)

    if not cert_result["valid"]:
        return {
            "valid": False,
            "certificate_valid": False,
            "document_valid": False,
            "document_sha256": doc_sha256,
            "certificate_result": cert_result,
            "reason": f"Verifikasi dibatalkan: {cert_result['reason']}",
            "verify_ms": round((time.perf_counter() - start) * 1000, 2),
        }

    cert_data = cert["certificate_data"]
    subject_alg = cert_data["subject_algorithm"]
    subject_pub = base64.b64decode(cert_data["subject_public_key_b64"])

    doc_valid = verify(document, signature, subject_alg, public_key=subject_pub)
    reason = (
        f"Dokumen sah dan terikat pada identitas {cert_data['subject']['nama']} ({cert_data['subject']['nim']})."
        if doc_valid
        else "Sertifikat sah, tetapi tanda tangan dokumen tidak cocok atau berkas telah dimodifikasi."
    )

    return {
        "valid": doc_valid,
        "certificate_valid": True,
        "document_valid": doc_valid,
        "subject": cert_data["subject"],
        "serial_number": cert_data.get("serial_number"),
        "algorithm": subject_alg,
        "document_sha256": doc_sha256,
        "certificate_result": cert_result,
        "reason": reason,
        "verify_ms": round((time.perf_counter() - start) * 1000, 2),
    }

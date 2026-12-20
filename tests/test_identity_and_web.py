import base64
import copy
import io
import json
import pytest

from app import app
from backend.identity_manager import (
    issue_certificate,
    verify_certificate,
    verify_document_with_certificate,
)
from backend.signature_manager import ALGORITHMS, sign_with_key


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.mark.parametrize("algorithm", list(ALGORITHMS.keys()))
def test_identity_certificate_lifecycle_and_tamper(algorithm):
    issued = issue_certificate(nama="Asril", nim="L0124001", algorithm=algorithm)
    cert = issued["certificate"]

    res_valid = verify_certificate(cert)
    assert res_valid["valid"] is True
    assert all(res_valid["checks"].values())

    # Tamper 1 character in subject name
    tampered_cert = copy.deepcopy(cert)
    tampered_cert["certificate_data"]["subject"]["nama"] = "AsriX"
    res_tampered = verify_certificate(tampered_cert)
    assert res_tampered["valid"] is False
    assert res_tampered["checks"]["signature_valid"] is False

    # Integrated document sign & verify using certificate
    doc = b"Dokumen resmi untuk uji integrasi sertifikat PQC."
    subject_priv = base64.b64decode(issued["subject_private_key_b64"])
    sig = sign_with_key(doc, subject_priv, algorithm)

    doc_res = verify_document_with_certificate(doc, sig, cert)
    assert doc_res["valid"] is True
    assert doc_res["certificate_valid"] is True
    assert doc_res["document_valid"] is True

    # Flip 1 byte in document -> must fail
    tampered_doc = bytes([doc[0] ^ 0x01]) + doc[1:]
    doc_res_tampered = verify_document_with_certificate(tampered_doc, sig, cert)
    assert doc_res_tampered["valid"] is False
    assert doc_res_tampered["document_valid"] is False


def test_web_index_and_health(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"PQC / SIGN" in res.data

    health = client.get("/health")
    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"


def test_web_keygen_sign_verify_and_custom_key(client):
    res_k = client.post("/api/keygen", json={"algorithm": "ML-DSA-65"})
    assert res_k.status_code == 200
    assert res_k.get_json()["public_key_bytes"] == 1952

    doc_bytes = b"Kontrak uji tanda tangan digital pascakuantum."
    res_s = client.post(
        "/api/sign",
        data={
            "algorithm": "ML-DSA-65",
            "file": (io.BytesIO(doc_bytes), "kontrak.txt"),
        },
        content_type="multipart/form-data",
    )
    assert res_s.status_code == 200
    sig_data = res_s.get_json()
    assert sig_data["signature_bytes"] == 3309

    # Verify valid with active key
    res_v = client.post(
        "/api/verify",
        data={
            "algorithm": "ML-DSA-65",
            "mode": "active",
            "signature_b64": sig_data["signature_b64"],
            "file": (io.BytesIO(doc_bytes), "kontrak.txt"),
        },
        content_type="multipart/form-data",
    )
    assert res_v.status_code == 200
    assert res_v.get_json()["valid"] is True

    # Tamper 1 byte -> verify must fail
    tampered_bytes = bytes([doc_bytes[0] ^ 0x01]) + doc_bytes[1:]
    res_v_bad = client.post(
        "/api/verify",
        data={
            "algorithm": "ML-DSA-65",
            "mode": "active",
            "signature_b64": sig_data["signature_b64"],
            "file": (io.BytesIO(tampered_bytes), "kontrak.txt"),
        },
        content_type="multipart/form-data",
    )
    assert res_v_bad.status_code == 200
    assert res_v_bad.get_json()["valid"] is False


def test_web_tamper_and_matrix_endpoints(client):
    doc_bytes = b"Data pengujian tamper lintas 4 algoritma."
    res_t = client.post(
        "/api/tamper",
        data={
            "algorithm": "ML-DSA-65",
            "file": (io.BytesIO(doc_bytes), "uji.txt"),
        },
        content_type="multipart/form-data",
    )
    assert res_t.status_code == 200
    cases = res_t.get_json()["cases"]
    assert cases["original"]["valid"] is True
    assert cases["flip_1_byte"]["valid"] is False
    assert cases["wrong_key"]["valid"] is False

    res_m = client.post(
        "/api/tamper-matrix",
        data={"file": (io.BytesIO(doc_bytes), "uji.txt")},
        content_type="multipart/form-data",
    )
    assert res_m.status_code == 200
    rows = res_m.get_json()["rows"]
    assert len(rows) == 4
    for row in rows:
        assert row["original_valid"] is True
        assert row["tamper_1byte_valid"] is False
        assert row["wrong_key_valid"] is False
        assert row["all_passed"] is True


def test_web_identity_and_document_integration(client):
    res_issue = client.post(
        "/api/identity/issue",
        json={"nama": "Asril", "nim": "L0124099", "algorithm": "ML-DSA-65"},
    )
    assert res_issue.status_code == 200
    issued = res_issue.get_json()

    res_cert_ok = client.post(
        "/api/identity/verify",
        json={"certificate": issued["certificate"]},
    )
    assert res_cert_ok.status_code == 200
    assert res_cert_ok.get_json()["valid"] is True

    # Sign document using subject's private key from certificate
    doc_bytes = b"Dokumen bertanda tangan identitas digital PQC."
    res_sign = client.post(
        "/api/sign",
        data={
            "algorithm": "ML-DSA-65",
            "subject_private_key_b64": issued["subject_private_key_b64"],
            "file": (io.BytesIO(doc_bytes), "surat.txt"),
        },
        content_type="multipart/form-data",
    )
    assert res_sign.status_code == 200
    sig_b64 = res_sign.get_json()["signature_b64"]

    # Verify document against JSON certificate
    res_verify = client.post(
        "/api/verify",
        data={
            "mode": "certificate",
            "signature_b64": sig_b64,
            "certificate_json": json.dumps(issued["certificate"]),
            "file": (io.BytesIO(doc_bytes), "surat.txt"),
        },
        content_type="multipart/form-data",
    )
    assert res_verify.status_code == 200
    body = res_verify.get_json()
    assert body["valid"] is True
    assert body["subject"]["nama"] == "Asril"

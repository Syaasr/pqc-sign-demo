import base64
import json
import os
import time
from flask import Flask, Response, jsonify, render_template, request

from backend.hash_manager import calculate_sha256_hex
from backend.identity_manager import (
    get_ca_status,
    issue_certificate,
    verify_certificate,
    verify_document_with_certificate,
)
from backend.signature_manager import (
    ALGORITHMS,
    generate_ephemeral_keypair,
    get_public_key,
    has_keypair,
    keygen,
    sign,
    sign_with_key,
    verify,
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB

ALGORITHM_META = {
    "ML-DSA-65": {"family": "PQC", "standard": "FIPS 204", "basis": "Lattice (Module-LWE/SIS)"},
    "SLH-DSA-SHA2-128s": {"family": "PQC", "standard": "FIPS 205", "basis": "Stateless Hash"},
    "RSA-2048": {"family": "KLASIK", "standard": "RSASSA-PSS", "basis": "Faktorisasi"},
    "ECDSA-P256": {"family": "KLASIK", "standard": "NIST P-256", "basis": "ECDLP"},
}


def _decode_b64(value: str, label: str) -> bytes:
    try:
        return base64.b64decode(value.strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"Format Base64 {label} tidak valid.") from exc


def _read_uploaded_file(field_name: str = "file") -> tuple[str, bytes]:
    uploaded = request.files.get(field_name)
    if uploaded is None or uploaded.filename == "":
        raise ValueError("Berkas dokumen wajib diunggah.")
    data = uploaded.read()
    if len(data) == 0:
        raise ValueError("Berkas dokumen tidak boleh kosong.")
    return uploaded.filename, data


def _flip_one_byte(document: bytes) -> tuple[bytes, int, int, int]:
    offset = 0
    original_byte = document[offset]
    flipped_byte = original_byte ^ 0x01
    tampered = bytes([flipped_byte]) + document[1:]
    return tampered, offset, original_byte, flipped_byte


@app.errorhandler(413)
def handle_large_file(_err):
    return jsonify({"error": "Ukuran berkas melebihi batas 10 MB."}), 413


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/health")
def health():
    return jsonify({"status": "ok", "algorithms": list(ALGORITHMS.keys())})


@app.get("/api/status")
def api_status():
    algo_status = []
    for name in ALGORITHMS:
        exists = has_keypair(name)
        pub_bytes = None
        pub_fp = None
        if exists:
            pub = get_public_key(name)
            pub_bytes = len(pub)
            pub_fp = calculate_sha256_hex(pub)[:16]
        meta = ALGORITHM_META[name]
        algo_status.append(
            {
                "name": name,
                "family": meta["family"],
                "standard": meta["standard"],
                "basis": meta["basis"],
                "has_keypair": exists,
                "public_key_bytes": pub_bytes,
                "public_key_fingerprint": pub_fp,
            }
        )
    return jsonify({"algorithms": algo_status, "ca": get_ca_status()})


@app.post("/api/keygen")
def api_keygen():
    payload = request.get_json(silent=True) or {}
    algorithm = payload.get("algorithm", "ML-DSA-65")

    try:
        start = time.perf_counter()
        pub, priv = keygen(algorithm)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(
        {
            "algorithm": algorithm,
            "public_key_bytes": len(pub),
            "private_key_bytes": len(priv),
            "public_key_fingerprint": calculate_sha256_hex(pub)[:16],
            "public_key_b64": base64.b64encode(pub).decode("ascii"),
            "keygen_ms": elapsed_ms,
        }
    )


@app.get("/api/public-key/<algorithm>")
def api_download_public_key(algorithm: str):
    if algorithm not in ALGORITHMS:
        return jsonify({"error": "Algoritma tidak didukung."}), 400
    if not has_keypair(algorithm):
        return jsonify({"error": "Keypair belum dibuat untuk algoritma ini."}), 404

    pub = get_public_key(algorithm)
    return Response(
        pub,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{algorithm}.pub"'},
    )


@app.post("/api/sign")
def api_sign():
    try:
        filename, document = _read_uploaded_file("file")
        algorithm = request.form.get("algorithm", "ML-DSA-65")
        if algorithm not in ALGORITHMS:
            return jsonify({"error": "Algoritma tidak didukung."}), 400

        custom_priv_b64 = request.form.get("subject_private_key_b64", "").strip()
        auto_generated = False

        start = time.perf_counter()
        if custom_priv_b64:
            priv_key = _decode_b64(custom_priv_b64, "kunci privat subjek")
            signature = sign_with_key(document, priv_key, algorithm)
            pub_size = None
            signer_mode = "certificate"
        else:
            if not has_keypair(algorithm):
                keygen(algorithm)
                auto_generated = True
            signature = sign(document, algorithm)
            pub_size = len(get_public_key(algorithm))
            signer_mode = "server"

        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        digest_hex = calculate_sha256_hex(document)

        return jsonify(
            {
                "filename": filename,
                "file_bytes": len(document),
                "algorithm": algorithm,
                "sha256": digest_hex,
                "signature_b64": base64.b64encode(signature).decode("ascii"),
                "signature_bytes": len(signature),
                "public_key_bytes": pub_size,
                "sign_ms": elapsed_ms,
                "auto_generated_keypair": auto_generated,
                "signer_mode": signer_mode,
            }
        )
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Gagal menandatangani dokumen: {exc}"}), 500


@app.post("/api/verify")
def api_verify():
    try:
        filename, document = _read_uploaded_file("file")
        mode = request.form.get("mode", "active")
        algorithm = request.form.get("algorithm", "ML-DSA-65")

        sig_file = request.files.get("signature_file")
        sig_b64 = request.form.get("signature_b64", "").strip()
        if sig_file and sig_file.filename:
            signature = sig_file.read()
        elif sig_b64:
            signature = _decode_b64(sig_b64, "signature")
        else:
            return jsonify({"error": "File signature (.sig) atau data signature wajib diisi."}), 400

        doc_sha256 = calculate_sha256_hex(document)

        if mode == "certificate":
            cert_file = request.files.get("certificate_file")
            cert_text = request.form.get("certificate_json", "").strip()
            if cert_file and cert_file.filename:
                cert_raw = cert_file.read().decode("utf-8")
            elif cert_text:
                cert_raw = cert_text
            else:
                return jsonify({"error": "Sertifikat identitas (.json) wajib diisi."}), 400

            try:
                cert_obj = json.loads(cert_raw)
            except json.JSONDecodeError:
                return jsonify({"error": "Sertifikat bukan JSON yang valid."}), 400

            result = verify_document_with_certificate(document, signature, cert_obj)
            result["filename"] = filename
            result["file_bytes"] = len(document)
            result["mode"] = "certificate"
            return jsonify(result)

        if algorithm not in ALGORITHMS:
            return jsonify({"error": "Algoritma tidak didukung."}), 400

        public_key = None
        if mode == "custom_key":
            pub_file = request.files.get("public_key_file")
            pub_b64 = request.form.get("public_key_b64", "").strip()
            if pub_file and pub_file.filename:
                public_key = pub_file.read()
            elif pub_b64:
                public_key = _decode_b64(pub_b64, "kunci publik")
            else:
                return jsonify({"error": "File kunci publik (.pub) wajib diunggah."}), 400
        elif not has_keypair(algorithm):
            return jsonify({"error": "Keypair aktif belum tersedia untuk algoritma ini."}), 400

        start = time.perf_counter()
        is_valid = verify(document, signature, algorithm, public_key=public_key)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

        reason = (
            "Dokumen asli dan tanda tangan terverifikasi sah."
            if is_valid
            else "Verifikasi gagal: berkas telah dimodifikasi, tanda tangan rusak, atau kunci publik tidak cocok."
        )

        return jsonify(
            {
                "valid": is_valid,
                "filename": filename,
                "file_bytes": len(document),
                "algorithm": algorithm,
                "mode": mode,
                "document_sha256": doc_sha256,
                "signature_bytes": len(signature),
                "verify_ms": elapsed_ms,
                "reason": reason,
            }
        )
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Gagal memverifikasi dokumen: {exc}"}), 500


@app.post("/api/tamper")
def api_tamper():
    try:
        filename, document = _read_uploaded_file("file")
        algorithm = request.form.get("algorithm", "ML-DSA-65")
        if algorithm not in ALGORITHMS:
            return jsonify({"error": "Algoritma tidak didukung."}), 400

        sig_b64 = request.form.get("signature_b64", "").strip()

        if sig_b64 and has_keypair(algorithm):
            signature = _decode_b64(sig_b64, "signature")
            orig_pub = get_public_key(algorithm)
        else:
            orig_pub, orig_priv = generate_ephemeral_keypair(algorithm)
            signature = sign_with_key(document, orig_priv, algorithm)

        orig_sha256 = calculate_sha256_hex(document)

        t0 = time.perf_counter()
        valid_original = verify(document, signature, algorithm, public_key=orig_pub)
        ms_original = round((time.perf_counter() - t0) * 1000, 2)

        tampered_doc, offset, byte_before, byte_after = _flip_one_byte(document)
        tampered_sha256 = calculate_sha256_hex(tampered_doc)
        t1 = time.perf_counter()
        valid_tampered = verify(tampered_doc, signature, algorithm, public_key=orig_pub)
        ms_tampered = round((time.perf_counter() - t1) * 1000, 2)

        wrong_pub, _ = generate_ephemeral_keypair(algorithm)
        t2 = time.perf_counter()
        valid_wrong_key = verify(document, signature, algorithm, public_key=wrong_pub)
        ms_wrong_key = round((time.perf_counter() - t2) * 1000, 2)

        return jsonify(
            {
                "filename": filename,
                "file_bytes": len(document),
                "algorithm": algorithm,
                "public_key_bytes": len(orig_pub),
                "signature_bytes": len(signature),
                "original_sha256": orig_sha256,
                "cases": {
                    "original": {
                        "label": "Dokumen Asli",
                        "valid": valid_original,
                        "expected": True,
                        "sha256": orig_sha256,
                        "verify_ms": ms_original,
                        "detail": "Dokumen utuh diverifikasi dengan kunci publik pemilik.",
                    },
                    "flip_1_byte": {
                        "label": "Modifikasi 1 Byte",
                        "valid": valid_tampered,
                        "expected": False,
                        "sha256": tampered_sha256,
                        "byte_offset": offset,
                        "byte_before": f"0x{byte_before:02X}",
                        "byte_after": f"0x{byte_after:02X}",
                        "verify_ms": ms_tampered,
                        "detail": f"Byte ke-{offset} diubah dari 0x{byte_before:02X} menjadi 0x{byte_after:02X}.",
                    },
                    "wrong_key": {
                        "label": "Kunci Publik Salah",
                        "valid": valid_wrong_key,
                        "expected": False,
                        "sha256": orig_sha256,
                        "orig_key_fp": calculate_sha256_hex(orig_pub)[:16],
                        "wrong_key_fp": calculate_sha256_hex(wrong_pub)[:16],
                        "verify_ms": ms_wrong_key,
                        "detail": "Dokumen asli diverifikasi menggunakan pasangan kunci publik lain.",
                    },
                },
            }
        )
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Gagal menjalankan tamper test: {exc}"}), 500


@app.post("/api/tamper-matrix")
def api_tamper_matrix():
    try:
        filename, document = _read_uploaded_file("file")
        orig_sha256 = calculate_sha256_hex(document)
        tampered_doc, offset, byte_before, byte_after = _flip_one_byte(document)
        tampered_sha256 = calculate_sha256_hex(tampered_doc)

        rows = []
        for alg in ALGORITHMS:
            t_start = time.perf_counter()
            pub, priv = generate_ephemeral_keypair(alg)
            sig = sign_with_key(document, priv, alg)
            wrong_pub, _ = generate_ephemeral_keypair(alg)

            res_orig = verify(document, sig, alg, public_key=pub)
            res_1byte = verify(tampered_doc, sig, alg, public_key=pub)
            res_wrong = verify(document, sig, alg, public_key=wrong_pub)
            total_ms = round((time.perf_counter() - t_start) * 1000, 2)

            rows.append(
                {
                    "algorithm": alg,
                    "family": ALGORITHM_META[alg]["family"],
                    "public_key_bytes": len(pub),
                    "signature_bytes": len(sig),
                    "original_valid": res_orig,
                    "tamper_1byte_valid": res_1byte,
                    "wrong_key_valid": res_wrong,
                    "all_passed": (res_orig is True and res_1byte is False and res_wrong is False),
                    "total_ms": total_ms,
                }
            )

        return jsonify(
            {
                "filename": filename,
                "file_bytes": len(document),
                "original_sha256": orig_sha256,
                "tampered_sha256": tampered_sha256,
                "byte_change": {
                    "offset": offset,
                    "before": f"0x{byte_before:02X}",
                    "after": f"0x{byte_after:02X}",
                },
                "rows": rows,
            }
        )
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Gagal menjalankan matriks tamper: {exc}"}), 500


@app.post("/api/identity/issue")
def api_identity_issue():
    payload = request.get_json(silent=True) or {}
    nama = payload.get("nama", "")
    nim = payload.get("nim", "")
    algorithm = payload.get("algorithm", "ML-DSA-65")

    try:
        result = issue_certificate(nama=nama, nim=nim, algorithm=algorithm)
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Gagal menerbitkan sertifikat: {exc}"}), 500


@app.post("/api/identity/verify")
def api_identity_verify():
    payload = request.get_json(silent=True) or {}
    cert = payload.get("certificate")
    if isinstance(cert, str):
        try:
            cert = json.loads(cert)
        except json.JSONDecodeError:
            return jsonify({"error": "Teks sertifikat bukan JSON yang valid."}), 400

    if not isinstance(cert, dict):
        return jsonify({"error": "Data sertifikat JSON wajib diisi."}), 400

    result = verify_certificate(cert, verify_against_local_ca=True)
    return jsonify(result)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "7860"))
    app.run(host="0.0.0.0", port=port, debug=False)

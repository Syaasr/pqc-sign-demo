# PQC / SIGN : Aplikasi Demo Pengamanan Dokumen & Identitas Digital

Aplikasi web ringan berbasis **Flask** (antarmuka monokrom hitam-putih, tanpa framework frontend berat) untuk demonstrasi dan pengujian tanda tangan digital **Post-Quantum Cryptography (PQC)** menggunakan **ML-DSA-65 (FIPS 204)** dan **SLH-DSA-SHA2-128s (FIPS 205)** beserta pembanding klasik **RSA-2048** dan **ECDSA-P256**.

## Fitur Utama

1. **01 DOKUMEN**: Pembangkitan keypair, penandatanganan dokumen (pre-hash SHA-256), unduh `.pub` / `.sig`, dan verifikasi memakai kunci aktif, file `.pub`, atau **Sertifikat Identitas Digital (.json)**.
2. **02 TAMPER**: Pengujian integritas otomatis untuk **dokumen asli**, **modifikasi 1 byte**, dan **kunci publik salah**, termasuk matriks pengujian serentak untuk seluruh 4 algoritma.
3. **03 IDENTITAS**: Penerbitan dan verifikasi **sertifikat identitas digital JSON deterministik** bertanda tangan CA PQC (`CA-PQC-UNS-INFORMATIKA`), beserta simulasi modifikasi data sertifikat dan integrasi langsung ke penandatanganan dokumen.

## Menjalankan Secara Lokal (Docker)

```bash
docker build -t pqc-sign-demo .
docker run --rm -p 7860:7860 pqc-sign-demo
```

Buka `http://localhost:7860` di browser.

## Deploy Gratis di Render (Docker)

1. Login ke [dashboard.render.com](https://dashboard.render.com) menggunakan akun GitHub.
2. Klik **New + -> Web Service** dan pilih repository ini (`pqc-sign-demo`).
3. Pilih **Language: Docker**, **Instance Type: Free**, lalu klik **Deploy Web Service**.
4. Endpoint health check tersedia di `/health`.

## Menjalankan Pengujian Otomatis & Benchmark

```bash
docker run --rm pqc-sign-demo pytest -v
docker run --rm pqc-sign-demo python3 benchmark.py
```

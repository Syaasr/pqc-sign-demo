# Dokumentasi Aplikasi Demo dan Pengujian (Bagian Asril)

Dokumen ini berisi draf teks siap pakai untuk **Subbab 3.5**, **Subbab 4.1**, dan **Subbab 4.2** pada laporan proyek UAS Kriptografi, lengkap dengan acuan berkas tangkapan layar (*screenshot*) di folder `docs/screenshots/`.

---

## 3.5 Aplikasi Demo (Asril)

Aplikasi demo dikembangkan sebagai antarmuka web ringan berbasis **Flask** (Python) dengan HTML, CSS, dan JavaScript murni tanpa pustaka antarmuka eksternal agar tetap cepat dijalankan di lingkungan lokal maupun dideploy secara gratis menggunakan kontainer Docker. Desain antarmuka menerapkan gaya monokrom hitam-putih dengan sudut tegas (`border-radius: 0`), tata letak grid dua kolom, serta teks ringkas agar status kriptografi dan bukti pengujian mudah dibaca.

Aplikasi terhubung langsung ke backend kriptografi (`backend/signature_manager.py`, `backend/hash_manager.py`, `backend/algorithms/`) dan modul identitas digital (`backend/identity_manager.py`) melalui REST API Flask pada `app.py`. Pengguna dapat memilih keempat algoritma secara langsung melalui bilah algoritma di bagian atas (`ML-DSA-65`, `SLH-DSA-SHA2-128s`, `RSA-2048`, dan `ECDSA-P256`), lalu menavigasi tiga modul utama:

1. **Tab 01 DOKUMEN**: Menyediakan pembangkitan pasangan kunci (*Generate Keypair*), pengunduhan kunci publik (`.pub`), penandatanganan berkas dengan tahap *pre-hash* SHA-256 (`.sig`), serta verifikasi tanda tangan menggunakan tiga mode kunci: kunci aktif server, berkas kunci publik `.pub` manual, atau **Sertifikat Identitas Digital (`.json`)**.
2. **Tab 02 TAMPER**: Menyediakan pengujian integritas satu klik untuk membandingkan tiga skenario pada berkas yang sama, yaitu dokumen asli, dokumen yang diubah sebesar 1 byte, dan verifikasi menggunakan pasangan kunci publik yang salah. Tersedia pula fitur matriks pengujian serentak untuk keempat algoritma sekaligus.
3. **Tab 03 IDENTITAS**: Mengintegrasikan modul identitas digital untuk menerbitkan sertifikat identitas berformat JSON deterministik (memuat nomor seri, nama, NIM, kunci publik subjek, algoritma, penerbit `CA-PQC-UNS-INFORMATIKA`, masa berlaku, nilai SHA-256, dan tanda tangan CA), memverifikasi keaslian sertifikat terhadap kunci publik CA, menyimulasikan manipulasi 1 karakter pada data subjek, serta langsung memakai sertifikat tersebut untuk menandatangani dan memverifikasi dokumen pada Tab 01.

Ringkasan endpoint utama aplikasi demo disajikan pada Tabel 3.1.

**Tabel 3.1 Daftar endpoint REST API aplikasi demo Flask**

| Endpoint | Metode | Fungsi |
|---|---|---|
| `/` | `GET` | Menyajikan antarmuka web monokrom PQC / SIGN |
| `/api/status` | `GET` | Mengembalikan status ketersediaan pasangan kunci untuk 4 algoritma dan CA |
| `/api/keygen` | `POST` | Membangkitkan pasangan kunci baru dan mencatat ukuran serta waktu eksekusi |
| `/api/public-key/<algorithm>` | `GET` | Mengunduh berkas kunci publik (`.pub`) algoritma terpilih |
| `/api/sign` | `POST` | Menghitung SHA-256 berkas dan membuat tanda tangan digital (kunci server atau kunci privat sertifikat) |
| `/api/verify` | `POST` | Memverifikasi berkas terhadap tanda tangan menggunakan kunci aktif, file `.pub`, atau sertifikat `.json` |
| `/api/tamper` | `POST` | Menjalankan pengujian integritas 3 skenario (asli, ubah 1 byte, kunci salah) pada algoritma aktif |
| `/api/tamper-matrix` | `POST` | Menjalankan pengujian tamper serentak pada keempat algoritma |
| `/api/identity/issue` | `POST` | Menerbitkan sertifikat identitas digital JSON deterministik bertanda tangan CA |
| `/api/identity/verify` | `POST` | Memverifikasi struktur, SHA-256, keabsahan CA, tanda tangan CA, dan masa berlaku sertifikat JSON |

---

## 4.1 Dokumentasi Aplikasi

Pengujian fungsional dan pengambilan tangkapan layar dilakukan pada aplikasi demo yang dijalankan di dalam kontainer Docker berbasis Python 3.12 dan `liboqs 0.17.0` (`liboqs-python==0.17.0`). Seluruh 28 kasus uji otomatis (`pytest -v`) yang mencakup modul hash, backend empat algoritma, modul identitas digital, dan seluruh endpoint web lulus seluruhnya (*28 passed*).

### 1. Penandatanganan dan Verifikasi Dokumen (ML-DSA-65)
*Berkas gambar:* `docs/screenshots/01_dokumen_sign_verify_valid.png`

Gambar 4.1 memperlihatkan alur pembangkitan pasangan kunci, pengunggahan berkas uji `dokumen_uji_pqc.txt` (206 byte), penandatanganan digital dengan algoritma **ML-DSA-65**, dan verifikasi berkas asli. Sistem menampilkan ringkasan SHA-256 berkas (`52690ee5180d844f244fcc590a2ab8bd559bd2c21e93d50deace59c3a5b9afc0`), ukuran kunci publik sebesar **1.952 byte**, ukuran tanda tangan sebesar **3.309 byte**, serta status verifikasi **`[ VALID ]`**.

### 2. Pengujian Tamper pada Algoritma Aktif
*Berkas gambar:* `docs/screenshots/02_tamper_test_mldsa.png`

Gambar 4.2 menampilkan hasil pengujian integritas pada algoritma **ML-DSA-65** terhadap tiga skenario sekaligus. Pada skenario **Dokumen Asli**, verifikasi menghasilkan status **`VALID`**. Pada skenario **Modifikasi 1 Byte**, pengubahan 1 bit pada byte ke-0 (dari `0x44` menjadi `0x45`) mengubah total ringkasan SHA-256 menjadi `4f16086ec2e0a9102af61e10bce21fdd1a30553b18abc4ba721be8d666b8ea0e` akibat *avalanche effect*, sehingga verifikasi langsung menghasilkan **`GAGAL`**. Pada skenario **Kunci Publik Salah**, verifikasi menggunakan pasangan kunci publik lain juga menghasilkan **`GAGAL`**.

### 3. Matriks Pengujian Tamper Lintas 4 Algoritma
*Berkas gambar:* `docs/screenshots/03_tamper_matrix_4algo.png`

Gambar 4.3 menampilkan hasil eksekusi serentak pengujian integritas pada keempat algoritma (**ML-DSA-65**, **SLH-DSA-SHA2-128s**, **RSA-2048**, dan **ECDSA-P256**) beserta perbandingan ukuran kunci publik dan tanda tangan dalam satuan byte.

### 4. Penerbitan dan Verifikasi Sertifikat Identitas Digital
*Berkas gambar:* `docs/screenshots/04_identitas_terbit_verifikasi_valid.png`

Gambar 4.4 menunjukkan modul **03 IDENTITAS** yang menerbitkan sertifikat identitas digital berformat JSON untuk subjek **Muhammad Irfan (`L0124063`)** menggunakan algoritma **ML-DSA-65** dan ditandatangani oleh `CA-PQC-UNS-INFORMATIKA`. Sertifikat menghasilkan berkas JSON berukuran **10.234 byte** (kunci publik subjek 1.952 byte dan tanda tangan CA 3.309 byte) dan lolos kelima tahap pemeriksaan (`STRUKTUR`, `SHA-256`, `CA`, `SIG CA`, dan `BERLAKU`) dengan status **`[ VALID ]`**.

### 5. Pengujian Modifikasi Data Sertifikat Identitas
*Berkas gambar:* `docs/screenshots/05_identitas_tamper_gagal.png`

Gambar 4.5 menunjukkan simulasi manipulasi 1 karakter pada atribut nama subjek di dalam JSON sertifikat (dari `Muhammad Irfan` menjadi `Muhammad IrfaX`). Perubahan satu karakter tersebut mengubah ringkasan SHA-256 kanonik sertifikat sehingga pemeriksaan `SHA-256` dan `SIG CA` langsung menolak sertifikat dengan status **`[ GAGAL ]`**.

### 6. Integrasi Penandatanganan dan Verifikasi Dokumen Berbasis Sertifikat Identitas
*Berkas gambar:* `docs/screenshots/06_integrasi_dokumen_sertifikat.png`

Gambar 4.6 membuktikan integrasi langsung antara modul dokumen dan modul identitas digital. Dokumen `dokumen_uji_pqc.txt` ditandatangani menggunakan kunci privat milik subjek sertifikat, lalu diverifikasi pada mode **`SERTIFIKAT .JSON`**. Sistem memverifikasi keabsahan sertifikat terhadap kunci publik CA terlebih dahulu, kemudian memverifikasi tanda tangan dokumen menggunakan kunci publik subjek di dalam sertifikat, dan menampilkan identitas penanda tangan **`Muhammad Irfan (L0124063)`** dengan status **`[ VALID ]`**.

---

## 4.2 Hasil Pengujian Tamper

Pengujian integritas (*tamper test*) dilakukan menggunakan berkas uji `dokumen_uji_pqc.txt` berukuran 206 byte dengan ringkasan SHA-256 asli `52690ee5180d844f244fcc590a2ab8bd559bd2c21e93d50deace59c3a5b9afc0`. Pada skenario modifikasi 1 byte, byte pertama berkas diubah dari `0x44` menjadi `0x45` (perubahan 1 bit melalui operasi XOR `0x01`), menghasilkan ringkasan SHA-256 baru `4f16086ec2e0a9102af61e10bce21fdd1a30553b18abc4ba721be8d666b8ea0e`. Pada skenario kunci publik salah, dokumen asli dan tanda tangan asli diverifikasi menggunakan kunci publik dari pasangan kunci baru yang berbeda.

Hasil pengujian tamper untuk keempat algoritma dirangkum pada Tabel 4.1.

**Tabel 4.1 Hasil pengujian integritas (tamper test) pada dokumen elektronik**

| Algoritma | Kategori | Ukuran Public Key (byte) | Ukuran Signature (byte) | Dokumen Asli | Modifikasi 1 Byte | Kunci Publik Salah | Kesesuaian Harapan |
|---|---|---:|---:|---|---|---|---|
| ML-DSA-65 | PQC (FIPS 204) | 1.952 | 3.309 | VALID | GAGAL | GAGAL | Sesuai |
| SLH-DSA-SHA2-128s | PQC (FIPS 205) | 32 | 7.856 | VALID | GAGAL | GAGAL | Sesuai |
| RSA-2048 | Klasik (PEM/PSS) | 451 | 256 | VALID | GAGAL | GAGAL | Sesuai |
| ECDSA-P256 | Klasik (PEM/DER) | 178 | 71 | VALID | GAGAL | GAGAL | Sesuai |

*Catatan: Ukuran kunci publik RSA-2048 (451 byte) dan ECDSA-P256 (178 byte) merupakan ukuran hasil pengodean format PEM SubjectPublicKeyInfo yang dihasilkan pustaka `cryptography`, sedangkan ML-DSA-65 (1.952 byte) dan SLH-DSA-SHA2-128s (32 byte) merupakan representasi biner baku sesuai standar NIST FIPS 204 dan FIPS 205.*

Selain pengujian pada dokumen elektronik, pengujian manipulasi turut dilakukan pada sertifikat identitas digital JSON (Tabel 4.2).

**Tabel 4.2 Hasil pengujian integritas pada sertifikat identitas digital JSON (ML-DSA-65)**

| Skenario Pengujian | Struktur | SHA-256 | CA Tepercaya | Tanda Tangan CA | Masa Berlaku | Hasil Akhir |
|---|---|---|---|---|---|---|
| Sertifikat asli (terbitan CA) | OK | OK | OK | OK | OK | VALID |
| Perubahan 1 karakter nama subjek (`Muhammad Irfan` -> `Muhammad IrfaX`) | OK | GAGAL | OK | GAGAL | OK | GAGAL |
| Verifikasi dokumen asli memakai sertifikat sah | OK | OK | OK | OK | OK | VALID |
| Verifikasi dokumen diubah 1 byte memakai sertifikat sah | OK | OK | OK | OK | OK | GAGAL |

Berdasarkan Tabel 4.1 dan Tabel 4.2, seluruh algoritma pascakuantum maupun klasik berhasil mendeteksi perubahan sekecil 1 byte pada berkas dokumen, ketidaksesuaian kunci publik, maupun perubahan 1 karakter pada atribut identitas sertifikat dengan tingkat keberhasilan deteksi 100%.

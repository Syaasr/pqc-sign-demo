from backend.signature_manager import ALGORITHMS, keygen, sign, verify


document = b"Dokumen pengujian Resyad"

for algorithm in ALGORITHMS:
    print("\nAlgoritma:", algorithm)

    keygen(algorithm)

    signature = sign(document, algorithm)

    print("Signature berhasil:", len(signature) > 0)
    print("Verifikasi asli:", verify(document, signature, algorithm))
    print("Verifikasi dokumen berubah:", verify(document + b"!", signature, algorithm))

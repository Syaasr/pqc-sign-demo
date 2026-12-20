import hashlib


def calculate_sha256(document: bytes) -> bytes:
    if not isinstance(document, bytes):
        raise TypeError("Dokumen harus berupa bytes.")

    return hashlib.sha256(document).digest()


def calculate_sha256_hex(document: bytes) -> str:
    if not isinstance(document, bytes):
        raise TypeError("Dokumen harus berupa bytes.")

    return hashlib.sha256(document).hexdigest()

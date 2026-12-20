from backend.hash_manager import calculate_sha256
from backend.key_manager import PUBLIC_DIR, PRIVATE_DIR, save_keypair, load_keypair

from backend.algorithms import mldsa, slhdsa, rsa, ecdsa


ALGORITHMS = {
    "ML-DSA-65": mldsa,
    "SLH-DSA-SHA2-128s": slhdsa,
    "RSA-2048": rsa,
    "ECDSA-P256": ecdsa
}


def validate_algorithm(algorithm: str):
    if algorithm not in ALGORITHMS:
        raise ValueError("Algoritma tidak didukung.")


def generate_ephemeral_keypair(algorithm: str):
    validate_algorithm(algorithm)
    return ALGORITHMS[algorithm].generate_keypair()


def has_keypair(algorithm: str) -> bool:
    validate_algorithm(algorithm)
    return (
        (PUBLIC_DIR / f"{algorithm}.pub").is_file()
        and (PRIVATE_DIR / f"{algorithm}.key").is_file()
    )


def get_public_key(algorithm: str) -> bytes:
    validate_algorithm(algorithm)
    public_key, _ = load_keypair(algorithm)
    return public_key


def keygen(algorithm: str):
    validate_algorithm(algorithm)

    public_key, private_key = ALGORITHMS[algorithm].generate_keypair()

    save_keypair(algorithm, public_key, private_key)

    return public_key, private_key


def sign_with_key(document: bytes, private_key: bytes, algorithm: str) -> bytes:
    validate_algorithm(algorithm)

    if not isinstance(document, bytes):
        raise TypeError("Dokumen harus berupa bytes.")

    digest = calculate_sha256(document)
    return ALGORITHMS[algorithm].sign_document(digest, private_key)


def sign(document: bytes, algorithm: str) -> bytes:
    validate_algorithm(algorithm)

    if not isinstance(document, bytes):
        raise TypeError("Dokumen harus berupa bytes.")

    _, private_key = load_keypair(algorithm)
    digest = calculate_sha256(document)

    return ALGORITHMS[algorithm].sign_document(digest, private_key)


def verify(
    document: bytes,
    signature: bytes,
    algorithm: str,
    public_key: bytes | None = None
) -> bool:
    validate_algorithm(algorithm)

    if not isinstance(document, bytes):
        raise TypeError("Dokumen harus berupa bytes.")

    try:
        if public_key is None:
            public_key, _ = load_keypair(algorithm)

        digest = calculate_sha256(document)

        return ALGORITHMS[algorithm].verify_signature(
            digest,
            signature,
            public_key
        )
    except Exception:
        return False

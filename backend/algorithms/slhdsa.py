import oqs


ALGORITHM = "SLH_DSA_PURE_SHA2_128S"


def generate_keypair():
    signer = oqs.Signature(ALGORITHM)

    try:
        public_key = signer.generate_keypair()
        private_key = signer.export_secret_key()

        return public_key, private_key
    finally:
        signer.free()


def sign_document(message: bytes, private_key: bytes) -> bytes:
    signer = oqs.Signature(ALGORITHM, secret_key=private_key)

    try:
        signature = signer.sign(message)
        return signature
    finally:
        signer.free()


def verify_signature(message: bytes, signature: bytes, public_key: bytes) -> bool:
    verifier = oqs.Signature(ALGORITHM)

    try:
        return verifier.verify(message, signature, public_key)
    except Exception:
        return False
    finally:
        verifier.free()

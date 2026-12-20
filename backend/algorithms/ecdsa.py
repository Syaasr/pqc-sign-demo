from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.exceptions import InvalidSignature


def generate_keypair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return public_bytes, private_bytes


def sign_document(digest: bytes, private_key: bytes) -> bytes:
    key = serialization.load_pem_private_key(private_key, password=None)

    return key.sign(
        digest,
        ec.ECDSA(Prehashed(hashes.SHA256()))
    )


def verify_signature(digest: bytes, signature: bytes, public_key: bytes) -> bool:
    key = serialization.load_pem_public_key(public_key)

    try:
        key.verify(
            signature,
            digest,
            ec.ECDSA(Prehashed(hashes.SHA256()))
        )
        return True
    except InvalidSignature:
        return False

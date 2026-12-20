from pathlib import Path
from cryptography.fernet import Fernet


BASE_DIR = Path(__file__).resolve().parent.parent
PUBLIC_DIR = BASE_DIR / "keys" / "public"
PRIVATE_DIR = BASE_DIR / "keys" / "private"
MASTER_KEY_PATH = Path.home() / ".pqc_backend" / "master.key"


def initialize_key_manager():
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    MASTER_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)

    if not MASTER_KEY_PATH.exists():
        key = Fernet.generate_key()
        MASTER_KEY_PATH.write_bytes(key)


def get_cipher():
    initialize_key_manager()
    key = MASTER_KEY_PATH.read_bytes()
    return Fernet(key)


def save_keypair(algorithm: str, public_key: bytes, private_key: bytes):
    cipher = get_cipher()

    public_path = PUBLIC_DIR / f"{algorithm}.pub"
    private_path = PRIVATE_DIR / f"{algorithm}.key"

    encrypted_private_key = cipher.encrypt(private_key)

    public_path.write_bytes(public_key)
    private_path.write_bytes(encrypted_private_key)


def load_keypair(algorithm: str):
    cipher = get_cipher()

    public_path = PUBLIC_DIR / f"{algorithm}.pub"
    private_path = PRIVATE_DIR / f"{algorithm}.key"

    public_key = public_path.read_bytes()
    encrypted_private_key = private_path.read_bytes()

    private_key = cipher.decrypt(encrypted_private_key)

    return public_key, private_key

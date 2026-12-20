from pathlib import Path

from backend.signature_manager import ALGORITHMS, keygen, sign, verify


BASE_DIR = Path(__file__).resolve().parent
SIGNATURE_DIR = BASE_DIR / "signatures"

SIGNATURE_DIR.mkdir(parents=True, exist_ok=True)


def get_signature_path(file_path: Path, algorithm: str):
    return SIGNATURE_DIR / f"{file_path.name}.{algorithm}.sig"


def select_algorithm():
    algorithms = list(ALGORITHMS.keys())

    print("\nPilih Algoritma:")

    for index, algorithm in enumerate(algorithms, 1):
        print(f"{index}. {algorithm}")

    choice = input("Pilihan: ")

    if not choice.isdigit() or not 1 <= int(choice) <= len(algorithms):
        print("Pilihan tidak valid.")
        return None

    return algorithms[int(choice) - 1]


def generate_keys():
    algorithm = select_algorithm()

    if algorithm is None:
        return

    keygen(algorithm)
    print(f"Keypair {algorithm} berhasil dibuat dan disimpan.")

def sign_file():
    algorithm = select_algorithm()

    if algorithm is None:
        return

    file_path = Path(input("Masukkan lokasi dokumen: ").strip().strip('"'))

    if not file_path.is_file():
        print("Dokumen tidak ditemukan.")
        return

    document = file_path.read_bytes()
    signature = sign(document, algorithm)

    signature_path = SIGNATURE_DIR / f"{file_path.name}.{algorithm}.sig"
    signature_path.write_bytes(signature)

    print("Tanda tangan digital berhasil dibuat.")
    print("Lokasi signature:", signature_path)


def verify_file():
    algorithm = select_algorithm()

    if algorithm is None:
        return

    file_path = Path(input("Masukkan lokasi dokumen: ").strip().strip('"'))

    if not file_path.is_file():
        print("Dokumen tidak ditemukan.")
        return

    signature_path = SIGNATURE_DIR / f"{file_path.name}.{algorithm}.sig"

    if not signature_path.is_file():
        print("File signature tidak ditemukan.")
        return

    document = file_path.read_bytes()
    signature = signature_path.read_bytes()

    result = verify(document, signature, algorithm)

    if result:
        print("VERIFIKASI BERHASIL: Dokumen asli dan valid.")
    else:
        print("VERIFIKASI GAGAL: Dokumen berubah atau signature tidak valid.")


def main():
    while True:
        print("\n===== POST-QUANTUM CRYPTOGRAPHY BACKEND =====")
        print("1. Generate Keypair")
        print("2. Tanda Tangan Digital")
        print("3. Verifikasi Dokumen")
        print("4. Keluar")

        choice = input("Pilih menu: ")

        if choice == "1":
            generate_keys()
        elif choice == "2":
            sign_file()
        elif choice == "3":
            verify_file()
        elif choice == "4":
            print("Program selesai.")
            break
        else:
            print("Pilihan tidak valid.")


if __name__ == "__main__":
    main()

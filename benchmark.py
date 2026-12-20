import json
import platform
import statistics
import time
from importlib.metadata import version

import oqs

from backend.signature_manager import ALGORITHMS, generate_ephemeral_keypair, sign_with_key, verify


SAMPLE_DOC = (
    "DOKUMEN UJI TANDA TANGAN DIGITAL PQC\n"
    "Program Studi Informatika - Universitas Sebelas Maret\n"
    "Algoritma: ML-DSA-65 / SLH-DSA-SHA2-128s / RSA-2048 / ECDSA-P256\n"
    "Status: Dokumen asli sebelum pengujian integritas."
).encode("utf-8")

ITERATIONS = {
    "ML-DSA-65": 50,
    "SLH-DSA-SHA2-128s": 10,
    "RSA-2048": 20,
    "ECDSA-P256": 50,
}


def run_benchmark():
    results = []
    for name in ALGORITHMS:
        n = ITERATIONS[name]
        t_kg, t_sg, t_vf = [], [], []
        pub_len = priv_len = sig_len = 0

        # Warmup
        pub, priv = generate_ephemeral_keypair(name)
        sig = sign_with_key(SAMPLE_DOC, priv, name)
        assert verify(SAMPLE_DOC, sig, name, public_key=pub)

        for _ in range(n):
            t0 = time.perf_counter()
            pub, priv = generate_ephemeral_keypair(name)
            t1 = time.perf_counter()
            sig = sign_with_key(SAMPLE_DOC, priv, name)
            t2 = time.perf_counter()
            ok = verify(SAMPLE_DOC, sig, name, public_key=pub)
            t3 = time.perf_counter()
            assert ok

            t_kg.append((t1 - t0) * 1000)
            t_sg.append((t2 - t1) * 1000)
            t_vf.append((t3 - t2) * 1000)
            pub_len, priv_len, sig_len = len(pub), len(priv), len(sig)

        results.append(
            {
                "algorithm": name,
                "iterations": n,
                "keygen_ms": round(statistics.mean(t_kg), 3),
                "keygen_std": round(statistics.stdev(t_kg), 3),
                "sign_ms": round(statistics.mean(t_sg), 3),
                "sign_std": round(statistics.stdev(t_sg), 3),
                "verify_ms": round(statistics.mean(t_vf), 3),
                "verify_std": round(statistics.stdev(t_vf), 3),
                "public_key_bytes": pub_len,
                "private_key_bytes": priv_len,
                "signature_bytes": sig_len,
            }
        )

    return {
        "environment": {
            "python": platform.python_version(),
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "liboqs": oqs.oqs_version(),
            "cryptography": version("cryptography"),
            "flask": version("flask"),
            "document_bytes": len(SAMPLE_DOC),
        },
        "results": results,
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))

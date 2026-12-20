import pytest

from backend.signature_manager import ALGORITHMS, keygen, sign, verify


@pytest.mark.parametrize("algorithm", ALGORITHMS.keys())
def test_signature_valid(algorithm):
    document = b"Dokumen pengujian kriptografi"

    keygen(algorithm)
    signature = sign(document, algorithm)

    assert verify(document, signature, algorithm)


@pytest.mark.parametrize("algorithm", ALGORITHMS.keys())
def test_modified_document(algorithm):
    document = b"Dokumen pengujian kriptografi"

    keygen(algorithm)
    signature = sign(document, algorithm)

    assert not verify(document + b" diubah", signature, algorithm)


@pytest.mark.parametrize("algorithm", ALGORITHMS.keys())
def test_modified_signature(algorithm):
    document = b"Dokumen pengujian kriptografi"

    keygen(algorithm)
    signature = sign(document, algorithm)

    modified_signature = signature[:-1] + bytes([signature[-1] ^ 1])

    assert not verify(document, modified_signature, algorithm)

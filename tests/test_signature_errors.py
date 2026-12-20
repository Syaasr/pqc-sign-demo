import pytest

from backend.signature_manager import keygen, sign, verify


def test_invalid_algorithm():
    with pytest.raises(ValueError):
        keygen("INVALID")


def test_invalid_document():
    with pytest.raises(TypeError):
        sign("dokumen", "ML-DSA-65")


def test_invalid_signature():
    keygen("ML-DSA-65")

    result = verify(
        b"Dokumen pengujian",
        b"signature tidak valid",
        "ML-DSA-65"
    )

    assert result is False


def test_wrong_public_key():
    keygen("ML-DSA-65")
    signature = sign(b"Dokumen pengujian", "ML-DSA-65")

    keygen("ML-DSA-65")

    result = verify(
        b"Dokumen pengujian",
        signature,
        "ML-DSA-65"
    )

    assert result is False

import pytest

from backend.hash_manager import calculate_sha256, calculate_sha256_hex


def test_sha256_digest():
    document = b"abc"

    result = calculate_sha256(document)

    assert result.hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_hex():
    document = b"abc"

    result = calculate_sha256_hex(document)

    assert result == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_length():
    document = b"Dokumen pengujian"

    result = calculate_sha256(document)

    assert len(result) == 32


def test_invalid_input():
    with pytest.raises(TypeError):
        calculate_sha256("abc")


import pytest

from cryptopals.aes import aes_ecb_decrypt


# --------------------------------------------------
# Test helpers
# --------------------------------------------------

KEY = b"YELLOW SUBMARINE"


def assert_aes_ecb_decrypt(ciphertext_hex, expected_plaintext):
    ciphertext = bytes.fromhex(ciphertext_hex)
    assert aes_ecb_decrypt(ciphertext, KEY) == expected_plaintext


def assert_aes_invalid_key():
    ciphertext = bytes.fromhex("00" * 16)

    with pytest.raises(ValueError):
        aes_ecb_decrypt(ciphertext, b"SHORT")


def assert_aes_invalid_ciphertext_length():
    with pytest.raises(ValueError):
        aes_ecb_decrypt(b"short", KEY)


def assert_aes_invalid_padding():
    ciphertext = bytes.fromhex(
        "455299603f6f3706eb19d5fb1de2d1ab"
    )

    with pytest.raises(ValueError):
        aes_ecb_decrypt(ciphertext, KEY)


def assert_aes_empty_ciphertext():
    with pytest.raises(ValueError):
        aes_ecb_decrypt(b"", KEY)


# --------------------------------------------------
# Central test runner
# --------------------------------------------------

def test_aes():
    test_cases = [

        # ==========================================
        # AES-128 ECB decryption
        # ==========================================

        (
            "AES - Known plaintext example",
            lambda: assert_aes_ecb_decrypt(
                "f0e906fbbb2e7a76a553ddf9920afd7b"
                "20824835c5dc7c2a9cfd36674deb031b",
                b"Cryptopals AES ECB test",
            ),
        ),

        (
            "AES - Plaintext exactly one block long",
            lambda: assert_aes_ecb_decrypt(
                "d1aa4f6578926542fbb6dd876cd20508"
                "60fa36707e45f499dba0f25b922301a5",
                b"YELLOW SUBMARINE",
            ),
        ),

        (
            "AES - Empty ciphertext",
            assert_aes_empty_ciphertext,
        ),

        (
            "AES - Invalid key length",
            assert_aes_invalid_key,
        ),

        (
            "AES - Invalid ciphertext length",
            assert_aes_invalid_ciphertext_length,
        ),

        (
            "AES - Invalid PKCS#7 padding",
            assert_aes_invalid_padding,
        ),
    ]

    total = len(test_cases)

    for number, (description, test_function) in enumerate(
        test_cases, start=1
    ):
        print(f"\nRunning test {number} of {total}: {description}")
        test_function()

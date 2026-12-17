import base64

import pytest

from cryptopals.aes import aes_ctr

# --------------------------------------------------
# Test helpers
# --------------------------------------------------

KEY = b"YELLOW SUBMARINE"


def assert_aes_ctr_known_vector():
    # Challenge 18 official test vector.
    ciphertext = base64.b64decode(
        b"L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ=="
    )

    expected_plaintext = b"Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby "

    # Verify decryption.
    assert aes_ctr(ciphertext, KEY, 0) == expected_plaintext

    # Verify encryption.
    assert aes_ctr(expected_plaintext, KEY, 0) == ciphertext


def assert_aes_ctr_round_trip():
    # Test encryption and decryption with arbitrary plaintext.
    plaintext = b"Hello, this is an AES-CTR test message!"

    # Encrypt the plaintext.
    ciphertext = aes_ctr(plaintext, KEY, 0)

    # Decrypt the ciphertext.
    decrypted_plaintext = aes_ctr(ciphertext, KEY, 0)

    assert decrypted_plaintext == plaintext


def assert_aes_ctr_partial_block():
    # CTR must support plaintext that is not a multiple of 16 bytes.
    plaintext = b"Partial block test"

    ciphertext = aes_ctr(plaintext, KEY, 0)

    # CTR must not add padding.
    assert len(ciphertext) == len(plaintext)

    # Verify that the original plaintext is recovered.
    assert aes_ctr(ciphertext, KEY, 0) == plaintext


def assert_aes_ctr_empty_plaintext():
    # Encrypting empty plaintext should return empty ciphertext.
    assert aes_ctr(b"", KEY, 0) == b""


def assert_aes_ctr_different_nonces():
    # Use the same plaintext with two different nonces.
    plaintext = b"Testing different CTR nonces."

    ciphertext1 = aes_ctr(plaintext, KEY, 0)
    ciphertext2 = aes_ctr(plaintext, KEY, 1)

    # Different nonces must produce different keystreams.
    assert ciphertext1 != ciphertext2

    # Verify that both ciphertexts decrypt correctly.
    assert aes_ctr(ciphertext1, KEY, 0) == plaintext
    assert aes_ctr(ciphertext2, KEY, 1) == plaintext


def assert_aes_ctr_invalid_nonce():
    # Negative nonce.
    with pytest.raises(ValueError):
        aes_ctr(b"test", KEY, -1)

    # Nonce exceeding the unsigned 64-bit range.
    with pytest.raises(ValueError):
        aes_ctr(b"test", KEY, 2**64)


def assert_aes_ctr_invalid_key():
    # AES requires a valid key length.
    with pytest.raises(ValueError):
        aes_ctr(b"test", b"SHORT", 0)


# --------------------------------------------------
# Central test runner
# --------------------------------------------------


def test_aes_ctr():
    test_cases = [
        # ==========================================
        # AES-CTR encryption and decryption
        # ==========================================
        (
            "AES-CTR - Challenge 18 known test vector",
            assert_aes_ctr_known_vector,
        ),
        (
            "AES-CTR - Encryption and decryption round trip",
            assert_aes_ctr_round_trip,
        ),
        (
            "AES-CTR - Partial final block",
            assert_aes_ctr_partial_block,
        ),
        (
            "AES-CTR - Empty plaintext",
            assert_aes_ctr_empty_plaintext,
        ),
        (
            "AES-CTR - Different nonces",
            assert_aes_ctr_different_nonces,
        ),
        # ==========================================
        # AES-CTR validation
        # ==========================================
        (
            "AES-CTR - Invalid nonce",
            assert_aes_ctr_invalid_nonce,
        ),
        (
            "AES-CTR - Invalid key length",
            assert_aes_ctr_invalid_key,
        ),
    ]

    total = len(test_cases)

    for number, (description, test_function) in enumerate(test_cases, start=1):
        print(f"\nRunning test {number} of {total}: {description}")
        test_function()

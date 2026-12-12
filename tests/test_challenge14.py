# Tests for Cryptopals Set 2, Challenge 14
import base64

from set02.challenge14 import (
    AesOracle,
    find_block_size,
    detect_ecb,
    byte_at_a_time_ecb_decrypt_harder,
)


def assert_equal(actual, expected):
    assert actual == expected, f"Expected {expected!r}, got {actual!r}"


def assert_oracle_consistency():
    # Initialize the oracle with a short test secret.
    oracle = AesOracle(base64.b64encode(b"test"))

    # Encrypt identical input twice.
    ciphertext1 = oracle(b"A" * 32)
    ciphertext2 = oracle(b"A" * 32)

    # Verify that the ciphertexts are identical.
    assert_equal(ciphertext1, ciphertext2)


def assert_block_size():
    # Initialize the oracle.
    oracle = AesOracle(base64.b64encode(b"test"))

    # Discover the block size.
    block_size = find_block_size(oracle)

    assert_equal(block_size, 16)


def assert_ecb_detection():
    # Initialize the oracle.
    oracle = AesOracle(base64.b64encode(b"test"))

    # Discover the block size.
    block_size = find_block_size(oracle)

    # Verify ECB detection.
    assert_equal(detect_ecb(oracle, block_size), True)


def assert_secret_recovered(secret: bytes):
    # Initialize the oracle with the test secret.
    oracle = AesOracle(base64.b64encode(secret))

    # Discover the block size.
    block_size = find_block_size(oracle)

    # Recover the secret.
    recovered_secret = byte_at_a_time_ecb_decrypt_harder(
        oracle,
        block_size,
    )

    # Verify the recovered secret.
    assert_equal(recovered_secret, secret)


def test_challenge14():
    test_cases = [
        ("Oracle produces consistent ciphertext", assert_oracle_consistency),
        ("Discover AES block size", assert_block_size),
        ("Detect AES-ECB mode", assert_ecb_detection),
        (
            "Recover a short unknown secret",
            lambda: assert_secret_recovered(b"test"),
        ),
        (
            "Recover a secret spanning multiple blocks",
            lambda: assert_secret_recovered(b"0123456789ABCDEF!"),
        ),
    ]

    total = len(test_cases)

    for number, (description, test_function) in enumerate(test_cases, start=1):
        print(f"\nRunning test {number} of {total}: {description}")
        test_function()


if __name__ == "__main__":
    test_challenge14()

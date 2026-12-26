from datetime import timedelta

import pytest

from set03.challenge24 import (
    generate_password_reset_token,
    is_time_seeded_token,
    mt19937_keystream,
    mt19937_stream_cipher,
    recover_mt19937_seed,
)


def test_challenge24():
    total_tests = 8

    # Test 1: Verify encryption and decryption.
    print(f"\nRunning test 1 of {total_tests}: Stream cipher encryption and decryption")

    plaintext = b"Hello, Cryptopals!"
    seed = 12345

    ciphertext = mt19937_stream_cipher(plaintext, seed)
    decrypted = mt19937_stream_cipher(ciphertext, seed)

    assert decrypted == plaintext
    assert ciphertext != plaintext

    # Test 2: Reject seeds outside the 16-bit range.
    print(f"\nRunning test 2 of {total_tests}: Reject invalid 16-bit seeds")

    with pytest.raises(ValueError):
        mt19937_stream_cipher(b"test", -1)

    with pytest.raises(ValueError):
        mt19937_stream_cipher(b"test", 65536)

    # Test 3: Recover the 16-bit seed using known plaintext.
    print(f"\nRunning test 3 of {total_tests}: Recover the 16-bit seed")

    seed = 1234
    known_plaintext = b"A" * 14
    plaintext = b"random-prefix-" + known_plaintext

    ciphertext = mt19937_stream_cipher(plaintext, seed)
    recovered_seed = recover_mt19937_seed(ciphertext, known_plaintext)

    assert recovered_seed == seed

    # Test 4: Generate a deterministic password reset token.
    print(f"\nRunning test 4 of {total_tests}: Generate password reset token")

    timestamp = 1700000000

    token1 = generate_password_reset_token(16, timestamp)
    token2 = generate_password_reset_token(16, timestamp)

    assert len(token1) == 16
    assert token1 == token2

    # Test 5: Detect a token generated from a recent timestamp seed.
    print(f"\nRunning test 5 of {total_tests}: Detect timestamp-seeded token")

    token = generate_password_reset_token(16, timestamp)

    detected = is_time_seeded_token(
        token,
        time_window=timedelta(seconds=10),
        current_time=timestamp + 5,
    )

    assert detected is True

    # Test 6: Reject a token generated outside the search window.
    print(f"\nRunning test 6 of {total_tests}: Reject timestamp outside search window")

    old_token = generate_password_reset_token(16, timestamp)

    detected = is_time_seeded_token(
        old_token,
        time_window=timedelta(seconds=10),
        current_time=timestamp + 100,
    )

    assert detected is False

    # Test 7: Reject a negative keystream length.
    print(f"\nRunning test 7 of {total_tests}: Reject negative keystream length")

    with pytest.raises(ValueError):
        mt19937_keystream(-1, 12345)

    # Test 8: Reject an invalid token search window.
    print(f"\nRunning test 8 of {total_tests}: Reject negative time window")

    with pytest.raises(ValueError):
        is_time_seeded_token(
            b"test-token",
            time_window=timedelta(seconds=-1),
            current_time=timestamp,
        )

import pytest

from set03.challenge20 import transpose_ciphertext


# --------------------------------------------------
# Test helpers
# --------------------------------------------------


def assert_transpose_ciphertext(ciphertext, key_size, expected):
    assert transpose_ciphertext(ciphertext, key_size) == expected


def assert_invalid_key_size():
    with pytest.raises(ValueError):
        transpose_ciphertext(b"ABCDEFGHIJ", 0)


# --------------------------------------------------
# Central test runner
# --------------------------------------------------


def test_challenge20():
    test_cases = [
        # ==========================================
        # Ciphertext transposition
        # ==========================================
        (
            "Transpose ciphertext into equal-sized blocks",
            lambda: assert_transpose_ciphertext(
                b"ABCDEFGHIJKLMNO",
                5,
                [
                    b"AFK",
                    b"BGL",
                    b"CHM",
                    b"DIN",
                    b"EJO",
                ],
            ),
        ),
        (
            "Transpose ciphertext with an incomplete final block",
            lambda: assert_transpose_ciphertext(
                b"ABCDEFGHIJKLM",
                5,
                [
                    b"AFK",
                    b"BGL",
                    b"CHM",
                    b"DI",
                    b"EJ",
                ],
            ),
        ),
        (
            "Reject zero key size",
            assert_invalid_key_size,
        ),
    ]

    total = len(test_cases)

    for number, (description, test_function) in enumerate(test_cases, start=1):
        print(f"\nRunning test {number} of {total}: {description}")
        test_function()

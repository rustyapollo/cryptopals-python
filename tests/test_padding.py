
from cryptopals.padding import pkcs7_pad, pkcs7_unpad


def assert_equal(actual, expected):
    assert actual == expected, f"Expected {expected!r}, got {actual!r}"


def assert_raises(expected_exception, test_function):
    try:
        test_function()
    except expected_exception:
        return

    raise AssertionError(
        f"Expected {expected_exception.__name__} to be raised"
    )


def test_pkcs7_padding():
    test_cases = [
        # PKCS#7 padding tests
        (
            "Pad YELLOW SUBMARINE to a block size of 20",
            lambda: assert_equal(
                pkcs7_pad(b"YELLOW SUBMARINE", 20),
                b"YELLOW SUBMARINE\x04\x04\x04\x04",
            ),
        ),
        (
            "Pad data to a block size of 16",
            lambda: assert_equal(
                pkcs7_pad(b"HELLO", 16),
                b"HELLO" + b"\x0b" * 11,
            ),
        ),
        (
            "Pad data to a block size of 8",
            lambda: assert_equal(
                pkcs7_pad(b"ICE ICE BABY", 8),
                b"ICE ICE BABY" + b"\x04" * 4,
            ),
        ),
        (
            "Add a full block when data already matches block size",
            lambda: assert_equal(
                pkcs7_pad(b"YELLOW SUBMARINE", 16),
                b"YELLOW SUBMARINE" + b"\x10" * 16,
            ),
        ),

        # PKCS#7 unpadding tests
        (
            "Remove padding from YELLOW SUBMARINE",
            lambda: assert_equal(
                pkcs7_unpad(
                    b"YELLOW SUBMARINE\x04\x04\x04\x04", 20
                ),
                b"YELLOW SUBMARINE",
            ),
        ),
        (
            "Remove padding from a full padded block",
            lambda: assert_equal(
                pkcs7_unpad(
                    b"YELLOW SUBMARINE" + b"\x10" * 16, 16
                ),
                b"YELLOW SUBMARINE",
            ),
        ),
        (
            "Remove one byte of padding",
            lambda: assert_equal(
                pkcs7_unpad(b"123456789012345\x01", 16),
                b"123456789012345",
            ),
        ),
        (
            "Remove multiple bytes of padding",
            lambda: assert_equal(
                pkcs7_unpad(b"ICE ICE BABY\x04\x04\x04\x04", 16),
                b"ICE ICE BABY",
            ),
        ),

        # Invalid PKCS#7 unpadding tests
        (
            "Reject empty data",
            lambda: assert_raises(
                ValueError,
                lambda: pkcs7_unpad(b"", 16),
            ),
        ),
        (
            "Reject data whose length is not a multiple of block size",
            lambda: assert_raises(
                ValueError,
                lambda: pkcs7_unpad(b"INVALID", 16),
            ),
        ),
        (
            "Reject zero padding length",
            lambda: assert_raises(
                ValueError,
                lambda: pkcs7_unpad(b"YELLOW SUBMARINE\x00", 16),
            ),
        ),
        (
            "Reject padding length greater than block size",
            lambda: assert_raises(
                ValueError,
                lambda: pkcs7_unpad(b"YELLOW SUBMARINE\x11", 16),
            ),
        ),
        (
            "Reject inconsistent padding bytes",
            lambda: assert_raises(
                ValueError,
                lambda: pkcs7_unpad(
                    b"ICE ICE BABY\x05\x05\x05\x04", 16
                ),
            ),
        ),
        (
            "Reject padding bytes that do not match the final byte",
            lambda: assert_raises(
                ValueError,
                lambda: pkcs7_unpad(
                    b"ICE ICE BABY\x01\x02\x03\x04", 16
                ),
            ),
        ),
    ]

    total = len(test_cases)

    for number, (description, test_function) in enumerate(test_cases, start=1):
        print(f"\nRunning test {number} of {total}: {description}")
        test_function()


if __name__ == "__main__":
    test_pkcs7_padding()

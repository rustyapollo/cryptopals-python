

from cryptopals.aes import aes_cbc_encrypt, aes_cbc_decrypt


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


def test_aes_cbc():
    # NIST AES-128 CBC test vector
    key = bytes.fromhex(
        "2b7e151628aed2a6abf7158809cf4f3c"
    )
    iv = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f"
    )

    plaintext = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710"
    )

    ciphertext = bytes.fromhex(
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7"
    )

    test_cases = [
        # AES-CBC encryption tests
        (
            "Encrypt a single 16-byte block",
            lambda: assert_equal(
                aes_cbc_encrypt(plaintext[:16], key, iv),
                ciphertext[:16],
            ),
        ),
        (
            "Encrypt multiple blocks using the NIST test vector",
            lambda: assert_equal(
                aes_cbc_encrypt(plaintext, key, iv),
                ciphertext,
            ),
        ),
        (
            "Reject plaintext that is not block-aligned",
            lambda: assert_raises(
                ValueError,
                lambda: aes_cbc_encrypt(b"Hello World", key, iv),
            ),
        ),
        (
            "Reject an invalid IV during encryption",
            lambda: assert_raises(
                ValueError,
                lambda: aes_cbc_encrypt(plaintext, key, b"\x00" * 15),
            ),
        ),

        # AES-CBC decryption tests
        (
            "Decrypt a single 16-byte block",
            lambda: assert_equal(
                aes_cbc_decrypt(ciphertext[:16], key, iv),
                plaintext[:16],
            ),
        ),
        (
            "Decrypt multiple blocks using the NIST test vector",
            lambda: assert_equal(
                aes_cbc_decrypt(ciphertext, key, iv),
                plaintext,
            ),
        ),
        (
            "Reject empty ciphertext",
            lambda: assert_raises(
                ValueError,
                lambda: aes_cbc_decrypt(b"", key, iv),
            ),
        ),
        (
            "Reject ciphertext that is not block-aligned",
            lambda: assert_raises(
                ValueError,
                lambda: aes_cbc_decrypt(b"INVALID", key, iv),
            ),
        ),
        (
            "Reject an invalid IV during decryption",
            lambda: assert_raises(
                ValueError,
                lambda: aes_cbc_decrypt(ciphertext, key, b"\x00" * 15),
            ),
        ),

        # AES-CBC verification tests
        (
            "Encrypt and decrypt a multi-block message",
            lambda: assert_equal(
                aes_cbc_decrypt(
                    aes_cbc_encrypt(plaintext, key, iv),
                    key,
                    iv,
                ),
                plaintext,
            ),
        ),
        (
            "Changing the IV produces different ciphertext",
            lambda: assert_equal(
                aes_cbc_encrypt(plaintext[:16], key, bytes(16))
                != aes_cbc_encrypt(plaintext[:16], key, iv),
                True,
            ),
        ),
    ]

    total = len(test_cases)

    for number, (description, test_function) in enumerate(test_cases, start=1):
        print(f"\nRunning test {number} of {total}: {description}")
        test_function()


if __name__ == "__main__":
    test_aes_cbc()

import pytest

from set04.challenge27 import (
    CBCKeyAsIVOracle,
    NonASCIIPlaintextError,
    modify_ciphertext,
    recover_key_from_error,
)


def test_challenge27():
    total_tests = 5

    key = b"YELLOW SUBMARINE"
    encrypt_userdata, decrypt_userdata = CBCKeyAsIVOracle(key)

    # Test 1: Verify normal encryption and decryption.
    print(f"\nRunning test 1 of {total_tests}: Normal CBC encryption and decryption")

    userdata = b"hello world"
    ciphertext = encrypt_userdata(userdata)
    decrypted = decrypt_userdata(ciphertext)

    expected = (
        b"comment1=cooking%20MCs;userdata="
        + userdata
        + b";comment2=%20like%20a%20pound%20of%20bacon"
    )

    assert decrypted == expected

    # Test 2: Verify that user input is sanitized.
    print(f"\nRunning test 2 of {total_tests}: Sanitize user input")

    ciphertext = encrypt_userdata(b";admin=true")
    decrypted = decrypt_userdata(ciphertext)

    assert b";admin=true" not in decrypted
    assert b"%3Badmin%3Dtrue" in decrypted

    # Test 3: Verify that modified ciphertext triggers a non-ASCII error.
    print(f"\nRunning test 3 of {total_tests}: Detect high-ASCII plaintext")

    ciphertext = encrypt_userdata(b"A" * 16)
    modified_ciphertext = modify_ciphertext(ciphertext)

    with pytest.raises(NonASCIIPlaintextError) as error:
        decrypt_userdata(modified_ciphertext)

    assert any(byte > 0x7F for byte in error.value.plaintext)

    # Test 4: Verify that the error message includes decrypted plaintext.
    print(f"\nRunning test 4 of {total_tests}: Include plaintext in error message")

    assert repr(error.value.plaintext) in str(error.value)

    # Test 5: Recover the AES key from the decrypted plaintext.
    print(f"\nRunning test 5 of {total_tests}: Recover AES key")

    recovered_key = recover_key_from_error(error.value)

    assert recovered_key == key

    # Verify that ciphertext modification preserves its length.
    assert len(modified_ciphertext) == len(ciphertext)

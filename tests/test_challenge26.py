from set04.challenge26 import (
    CTROracle,
    ctr_bitflip_attack,
)


def test_challenge26():
    total_tests = 4

    encrypt_userdata, is_admin = CTROracle()

    # Test 1: Ordinary user input should not grant admin access.
    print(f"\nRunning test 1 of {total_tests}: Reject ordinary user input")

    ciphertext = encrypt_userdata(b"hello world")

    assert is_admin(ciphertext) is False

    # Test 2: Direct injection should be prevented by sanitization.
    print(f"\nRunning test 2 of {total_tests}: Sanitize malicious user input")

    ciphertext = encrypt_userdata(b";admin=true")

    assert is_admin(ciphertext) is False

    # Test 3: CTR bitflipping should inject the admin token.
    print(f"\nRunning test 3 of {total_tests}: Inject admin token using bitflipping")

    attacked_ciphertext = ctr_bitflip_attack(encrypt_userdata)

    assert is_admin(attacked_ciphertext) is True

    # Test 4: The attack should not change the ciphertext length.
    print(f"\nRunning test 4 of {total_tests}: Preserve ciphertext length")

    original_ciphertext = encrypt_userdata(b":admin<true")

    attacked_ciphertext = ctr_bitflip_attack(encrypt_userdata)

    assert len(attacked_ciphertext) == len(original_ciphertext)

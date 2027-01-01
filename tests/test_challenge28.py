from set04.challenge28 import (
    sha1,
    sha1_mac,
    verify_sha1_mac,
)


def test_challenge28():
    total_tests = 7

    # Test 1: SHA-1 of an empty message.
    print(f"\nRunning test 1 of {total_tests}: SHA-1 empty message")

    assert sha1(b"").hex() == ("da39a3ee5e6b4b0d3255bfef95601890afd80709")

    # Test 2: SHA-1 of abc.
    print(f"\nRunning test 2 of {total_tests}: SHA-1 abc")

    assert sha1(b"abc").hex() == ("a9993e364706816aba3e25717850c26c9cd0d89d")

    # Test 3: SHA-1 of a multi-block message.
    print(f"\nRunning test 3 of {total_tests}: SHA-1 multi-block message")

    message = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"

    assert sha1(message).hex() == ("84983e441c3bd26ebaae4aa1f95129e5e54670f1")

    # Test 4: Generate and verify a valid SHA-1 MAC.
    print(f"\nRunning test 4 of {total_tests}: Verify valid MAC")

    key = b"secret-key"
    message = b"Hello, Cryptopals!"

    mac = sha1_mac(key, message)

    assert len(mac) == 20
    assert verify_sha1_mac(key, message, mac) is True

    # Test 5: Reject a modified message.
    print(f"\nRunning test 5 of {total_tests}: Reject modified message")

    tampered_message = message + b" modified"

    assert verify_sha1_mac(key, tampered_message, mac) is False

    # Test 6: Reject a MAC created with the wrong key.
    print(f"\nRunning test 6 of {total_tests}: Reject wrong key")

    wrong_key_mac = sha1_mac(b"wrong-key", message)

    assert verify_sha1_mac(key, message, wrong_key_mac) is False

    # Test 7: Reject a modified MAC.
    print(f"\nRunning test 7 of {total_tests}: Reject modified MAC")

    tampered_mac = bytes([mac[0] ^ 1]) + mac[1:]

    assert verify_sha1_mac(key, message, tampered_mac) is False

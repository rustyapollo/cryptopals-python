# Cryptopals Set 2, Challenge 15: PKCS#7 padding validation
from cryptopals.padding import is_pkcs7_padded


def main():
    # Results of the PKCS#7 padding validation function.
    assert is_pkcs7_padded(b"ICE ICE BABY\x04\x04\x04\x04", 16) is True
    assert is_pkcs7_padded(b"ICE ICE BABY\x05\x05\x05\x05", 16) is False
    assert is_pkcs7_padded(b"ICE ICE BABY\x01\x02\x03\x04", 16) is False
    assert is_pkcs7_padded(b"ICE ICE BABY", 16) is False


if __name__ == "__main__":
    main()

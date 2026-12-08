# Cryptopals Set 2, Challenge 10: Implement CBC mode
from cryptopals.aes import aes_cbc_decrypt, aes_cbc_encrypt
from cryptopals.padding import pkcs7_pad, pkcs7_unpad


def main():
    # Define the AES key and initialization vector.
    key = b"YELLOW SUBMARINE"
    iv = b"\x00" * 16

    # Define the plaintext.
    plaintext = b"Hello, World! This is a test message."

    # Apply PKCS#7 padding.
    padded_plaintext = pkcs7_pad(plaintext, 16)

    # Encrypt using AES-CBC.
    ciphertext = aes_cbc_encrypt(padded_plaintext, key, iv)

    print("Ciphertext:", ciphertext.hex())

    # Decrypt using AES-CBC.
    decrypted_padded_plaintext = aes_cbc_decrypt(ciphertext, key, iv)

    # Remove PKCS#7 padding.
    decrypted_plaintext = pkcs7_unpad(decrypted_padded_plaintext, 16)

    print("Decrypted Plaintext:", decrypted_plaintext)

    # Verify that decryption recovered the original plaintext.
    assert decrypted_plaintext == plaintext


if __name__ == "__main__":
    main()

# Cryptopals Set 2, Challenge 11: An ECB/CBC detection oracle
import os
import random

from cryptopals.aes import aes_cbc_encrypt, aes_ecb_encrypt
from cryptopals.padding import pkcs7_pad


def AesOracle():
    # Generate a random AES key.
    key = os.urandom(16)

    # Randomly choose between ECB and CBC modes.
    mode = random.choice(["ECB", "CBC"])

    # Generate random prefix and suffix lengths.
    prefix_length = random.randint(5, 10)
    suffix_length = random.randint(5, 10)

    # Generate random prefix and suffix bytes.
    prefix = os.urandom(prefix_length)
    suffix = os.urandom(suffix_length)

    def oracle(input_data: bytes) -> bytes:
        # Concatenate the prefix, input data, and suffix.
        plaintext = prefix + input_data + suffix

        # Apply PKCS#7 padding to the plaintext.
        padded_plaintext = pkcs7_pad(plaintext, 16)

        if mode == "ECB":
            # Encrypt using AES-ECB mode.
            ciphertext = aes_ecb_encrypt(padded_plaintext, key)
        else:
            # Encrypt using AES-CBC mode with a random IV.
            iv = os.urandom(16)
            ciphertext = aes_cbc_encrypt(padded_plaintext, key, iv)

        return ciphertext

    return oracle, mode


def detect_encryption_mode(ciphertext: bytes) -> str:
    # Split the ciphertext into 16-byte blocks.
    block_size = 16
    blocks = [
        ciphertext[i : i + block_size] for i in range(0, len(ciphertext), block_size)
    ]

    # Check for duplicate blocks to detect ECB mode.
    unique_blocks = set(blocks)
    if len(unique_blocks) < len(blocks):
        return "ECB"
    else:
        return "CBC"


def main():
    # Initialize the oracle with a random key and random prefix/suffix lengths.
    oracle, expected_mode = AesOracle()

    # Generate input data consisting of 64 zero bytes.
    input_data = bytes([0] * 64)

    # Get the ciphertext from the oracle.
    ciphertext = oracle(input_data)

    # Print the ciphertext in hexadecimal format.
    print("Ciphertext:", ciphertext.hex())

    # Detect the encryption mode.
    detected_mode = detect_encryption_mode(ciphertext)

    # Compare the expected and detected modes.
    result = "PASSED" if detected_mode == expected_mode else "FAILED"

    print(f"Expected:  {expected_mode}")
    print(f"Detected:  {detected_mode}")
    print(f"Result:    {result}")

    assert detected_mode == expected_mode


if __name__ == "__main__":
    main()

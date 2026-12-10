# Cryptopals Set 2, Challenge 12: Byte-at-a-time ECB decryption (Simpler)
import base64
import os

from cryptopals.aes import aes_ecb_encrypt, count_aes_ecb_repetitions
from cryptopals.padding import pkcs7_pad


def AesOracle():
    # Generate a random AES-128 key.
    key = os.urandom(16)

    # Store the unknown Base64-encoded string.
    unknown_string = (
        b"Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
        b"aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
        b"dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
        b"YnkK"
    )

    # Decode the unknown string from Base64.
    unknown_bytes = base64.b64decode(unknown_string)

    def oracle(input_data: bytes) -> bytes:
        # Append the unknown string to the input data.
        plaintext = input_data + unknown_bytes

        # Apply PKCS#7 padding.
        padded_plaintext = pkcs7_pad(plaintext, 16)

        # Encrypt using AES-ECB.
        return aes_ecb_encrypt(padded_plaintext, key)

    return oracle


def find_block_size(oracle) -> int:
    # Get the initial ciphertext length.
    initial_length = len(oracle(b""))

    # Increase the input length until the ciphertext grows.
    for i in range(1, 256):
        ciphertext_length = len(oracle(b"A" * i))

        if ciphertext_length > initial_length:
            return ciphertext_length - initial_length

    raise ValueError("Could not determine block size.")


def find_secret_length(oracle, block_size: int) -> int:
    # Get the initial ciphertext length.
    initial_length = len(oracle(b""))

    # Find the first input length that increases the ciphertext size.
    for i in range(1, block_size + 1):
        ciphertext_length = len(oracle(b"A" * i))

        if ciphertext_length > initial_length:
            return initial_length - i

    raise ValueError("Could not determine secret length.")


def detect_ecb(oracle, block_size: int) -> bool:
    # Encrypt several identical blocks.
    ciphertext = oracle(b"A" * (block_size * 4))

    # ECB produces repeated ciphertext blocks for repeated plaintext blocks.
    return count_aes_ecb_repetitions(ciphertext) > 0


def get_next_byte(oracle, block_size: int, recovered_secret: bytes) -> bytes:
    # Calculate the number of bytes needed to align the next unknown byte.
    prefix_length = block_size - 1 - (len(recovered_secret) % block_size)
    prefix = b"A" * prefix_length

    # Determine which ciphertext block contains the unknown byte.
    block_index = len(recovered_secret) // block_size

    # Get the target ciphertext block.
    target_ciphertext = oracle(prefix)
    start = block_index * block_size
    end = start + block_size
    target_block = target_ciphertext[start:end]

    # Try every possible byte value.
    for candidate in range(256):
        # Construct input using the known bytes and candidate byte.
        test_input = prefix + recovered_secret + bytes([candidate])

        # Encrypt the test input.
        test_ciphertext = oracle(test_input)

        # Extract the corresponding ciphertext block.
        test_block = test_ciphertext[start:end]

        # Compare the candidate block with the target block.
        if test_block == target_block:
            return bytes([candidate])

    raise ValueError("Could not recover the next byte.")


def byte_at_a_time_ecb_decrypt(oracle) -> bytes:
    # Discover the AES block size.
    block_size = find_block_size(oracle)

    # Verify that the oracle uses ECB mode.
    if not detect_ecb(oracle, block_size):
        raise ValueError("Oracle is not using ECB mode.")

    # Determine the length of the unknown string.
    secret_length = find_secret_length(oracle, block_size)

    # Recover the unknown string one byte at a time.
    recovered_secret = b""

    for i in range(secret_length):
        next_byte = get_next_byte(oracle, block_size, recovered_secret)

        recovered_secret += next_byte

        print(
            f"\rRecovering byte {i + 1} of {secret_length}",
            end="",
            flush=True,
        )

    print()

    return recovered_secret


def main():
    # Initialize the encryption oracle.
    oracle = AesOracle()

    # Discover the block size.
    block_size = find_block_size(oracle)
    print(f"Block size: {block_size} bytes")

    # Verify ECB mode.
    is_ecb = detect_ecb(oracle, block_size)
    print(f"ECB detected: {is_ecb}")

    assert block_size == 16
    assert is_ecb

    # Recover the unknown string.
    recovered_secret = byte_at_a_time_ecb_decrypt(oracle)

    # Display the recovered string.
    print("Recovered secret:")
    print(recovered_secret.decode("ascii"))


if __name__ == "__main__":
    main()

# Cryptopals Set 2, Challenge 14: Byte-at-a-time ECB decryption (Harder)
import base64
import os
import random

from cryptopals.aes import aes_ecb_encrypt, count_aes_ecb_repetitions
from cryptopals.padding import pkcs7_pad


def AesOracle(unknown_string: bytes):
    # Generate a random AES-128 key.
    key = os.urandom(16)

    # Generate a random prefix with a random length.
    random_prefix = os.urandom(random.randint(0, 255))

    # Decode the unknown string from Base64.
    unknown_bytes = base64.b64decode(unknown_string)

    def oracle(input_data: bytes) -> bytes:
        # Prepend the random prefix and append the unknown string.
        plaintext = random_prefix + input_data + unknown_bytes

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


def detect_ecb(oracle, block_size: int) -> bool:
    # Encrypt several identical blocks.
    ciphertext = oracle(b"A" * (block_size * 4))

    # Check for repeated ciphertext blocks.
    return count_aes_ecb_repetitions(ciphertext) > 0


def find_prefix_alignment(oracle, block_size: int) -> tuple[int, int, int]:
    # Generate three identical blocks for the alignment test.
    marker_length = block_size * 3

    # Try every possible alignment padding length.
    for padding_length in range(block_size):
        # Encrypt three identical B blocks.
        first_ciphertext = oracle(b"A" * padding_length + b"B" * marker_length)

        # Encrypt three identical C blocks.
        second_ciphertext = oracle(b"A" * padding_length + b"C" * marker_length)

        # Split both ciphertexts into blocks.
        first_blocks = [
            first_ciphertext[i : i + block_size]
            for i in range(0, len(first_ciphertext), block_size)
        ]

        second_blocks = [
            second_ciphertext[i : i + block_size]
            for i in range(0, len(second_ciphertext), block_size)
        ]

        # Look for three consecutive identical blocks in both ciphertexts.
        for block_index in range(len(first_blocks) - 2):
            first_run = first_blocks[block_index : block_index + 3]
            second_run = second_blocks[block_index : block_index + 3]

            if (
                first_run[0] == first_run[1] == first_run[2]
                and second_run[0] == second_run[1] == second_run[2]
                and first_run[0] != second_run[0]
            ):
                # Calculate the original random prefix length.
                prefix_length = block_index * block_size - padding_length

                # Return prefix length, alignment padding, and first controlled block.
                return prefix_length, padding_length, block_index

    raise ValueError("Could not determine random prefix alignment.")


def find_secret_length(oracle, block_size: int, prefix_length: int) -> int:
    # Get the initial ciphertext length.
    initial_length = len(oracle(b""))

    # Increase the input length until the ciphertext grows.
    for input_length in range(1, block_size + 1):
        ciphertext_length = len(oracle(b"A" * input_length))

        if ciphertext_length > initial_length:
            # Remove the prefix and input length from the ciphertext length.
            return initial_length - input_length - prefix_length

    raise ValueError("Could not determine secret length.")


def get_next_byte(
    oracle,
    block_size: int,
    recovered_bytes: bytes,
    alignment_padding: bytes,
    first_block_index: int,
) -> bytes:
    # Calculate the padding needed to align the next unknown byte.
    padding_length = block_size - 1 - (len(recovered_bytes) % block_size)
    attack_padding = b"A" * padding_length

    # Encrypt the input used to obtain the target ciphertext block.
    target_ciphertext = oracle(alignment_padding + attack_padding)

    # Determine which block contains the next unknown byte.
    block_index = first_block_index + len(recovered_bytes) // block_size
    block_start = block_index * block_size
    block_end = block_start + block_size

    # Extract the target ciphertext block.
    target_block = target_ciphertext[block_start:block_end]

    # Try every possible byte value.
    for candidate in range(256):
        # Construct the input using the known bytes and candidate byte.
        test_input = (
            alignment_padding + attack_padding + recovered_bytes + bytes([candidate])
        )

        # Encrypt the candidate input.
        test_ciphertext = oracle(test_input)

        # Extract the corresponding ciphertext block.
        test_block = test_ciphertext[block_start:block_end]

        # Check whether the candidate matches the target block.
        if test_block == target_block:
            return bytes([candidate])

    raise ValueError("Could not recover the next byte.")


def byte_at_a_time_ecb_decrypt_harder(oracle, block_size: int) -> bytes:
    # Find the random prefix length and required alignment padding.
    prefix_length, padding_length, first_block_index = find_prefix_alignment(
        oracle, block_size
    )

    print(f"Random prefix length: {prefix_length} bytes")
    print(f"Alignment padding:    {padding_length} bytes")

    # Determine the length of the unknown string.
    secret_length = find_secret_length(oracle, block_size, prefix_length)

    print(f"Unknown secret length: {secret_length} bytes")

    # Prepare the alignment padding.
    alignment_padding = b"A" * padding_length

    # Recover the unknown string one byte at a time.
    recovered_bytes = bytearray()

    for i in range(secret_length):
        next_byte = get_next_byte(
            oracle,
            block_size,
            bytes(recovered_bytes),
            alignment_padding,
            first_block_index,
        )

        recovered_bytes.extend(next_byte)

        print(
            f"\rRecovering byte {i + 1} of {secret_length}",
            end="",
            flush=True,
        )

    print()

    return bytes(recovered_bytes)


def main():
    # Store the unknown Base64-encoded string.
    unknown_string = (
        b"Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
        b"aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
        b"dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
        b"YnkK"
    )

    # Initialize the encryption oracle with a random prefix.
    oracle = AesOracle(unknown_string)

    # Discover the block size.
    block_size = find_block_size(oracle)
    print(f"Block size: {block_size} bytes")

    # Verify ECB mode.
    is_ecb = detect_ecb(oracle, block_size)
    print(f"ECB detected: {is_ecb}")

    assert block_size == 16
    assert is_ecb

    # Recover the unknown string.
    recovered_secret = byte_at_a_time_ecb_decrypt_harder(
        oracle,
        block_size,
    )

    # Display the recovered string.
    print("\nRecovered secret:")
    print(recovered_secret.decode("ascii"))


if __name__ == "__main__":
    main()

# Cryptopals Set 3, Challenge 20: Break fixed-nonce CTR statistically
import base64
import os
from pathlib import Path

from cryptopals.aes import aes_ctr
from cryptopals.xor import score_english


def encrypt_messages(plaintexts: list[bytes]) -> list[bytes]:
    # Generate one random AES-128 key.
    key = os.urandom(16)

    # Use the same nonce for every message.
    nonce = 0

    # Encrypt each message independently using the same key and nonce.
    ciphertexts = [aes_ctr(plaintext, key, nonce) for plaintext in plaintexts]

    return ciphertexts


def break_repeating_key_xor_known_size(
    ciphertext: bytes,
    key_size: int,
) -> tuple[bytes, bytes]:
    # Collect bytes at the same position across all ciphertexts.
    transposed_blocks = []
    for i in range(key_size):
        block = ciphertext[i::key_size]
        transposed_blocks.append(block)
    # Alternativce, more compact.
    # transposed_blocks = [ciphertext[i::key_size] for i in range(key_size)]

    # Store the recovered key bytes.
    key = bytearray()

    # Recover each key byte independently.
    for block in transposed_blocks:
        best_score = float("-inf")
        best_key_byte = 0

        # Try every possible single-byte XOR key.
        for candidate in range(256):
            # Decrypt the transposed block using the candidate key.
            plaintext = bytes(value ^ candidate for value in block)

            # Score the resulting plaintext using existing English frequencies.
            score = score_english(plaintext)

            if score > best_score:
                best_score = score
                best_key_byte = candidate

        key.append(best_key_byte)

    # Decrypt the complete ciphertext using the recovered repeating key.
    plaintext = bytes(value ^ key[i % key_size] for i, value in enumerate(ciphertext))

    return bytes(key), plaintext


def transpose_ciphertext(ciphertext: bytes, key_size: int) -> list[bytes]:
    # Validate the key size.
    if key_size <= 0:
        raise ValueError("Key size must be greater than zero.")

    # Group ciphertext bytes by their position within the key.
    transposed_blocks = []

    for i in range(key_size):
        block = ciphertext[i::key_size]
        transposed_blocks.append(block)

    return transposed_blocks


def main():
    # Read the Base64-encoded strings from the data file.
    with open(
        Path(__file__).resolve().parents[2] / "data/set03/challenge20.txt",
        "r",
    ) as f:
        encoded_lines = [line.strip() for line in f if line.strip()]

    # Decode the Base64 strings.
    plaintexts = [base64.b64decode(line) for line in encoded_lines]

    # Encrypt all messages independently using the same key and nonce.
    ciphertexts = encrypt_messages(plaintexts)

    print(f"Encrypted messages: {len(ciphertexts)}")

    # Find the length of the shortest ciphertext.
    common_length = min(len(ciphertext) for ciphertext in ciphertexts)

    # Truncate every ciphertext to the same length.
    truncated_ciphertexts = [ciphertext[:common_length] for ciphertext in ciphertexts]

    # Concatenate all ciphertexts.
    combined_ciphertext = b"".join(truncated_ciphertexts)

    # Recover the repeating XOR key using the known key size.
    key, combined_plaintext = break_repeating_key_xor_known_size(
        combined_ciphertext,
        common_length,
    )

    print(f"Common ciphertext length: {common_length} bytes")
    print(f"Recovered keystream length: {len(key)} bytes")

    # Split the recovered plaintext back into individual messages.
    recovered_messages = [
        combined_plaintext[i : i + common_length]
        for i in range(0, len(combined_plaintext), common_length)
    ]

    # Display the recovered messages.
    print("\nRecovered plaintexts:\n")

    for number, plaintext in enumerate(recovered_messages, start=1):
        print(f"{number:02}: {plaintext.decode('ascii', errors='replace')}")


if __name__ == "__main__":
    main()

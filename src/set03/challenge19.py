# Cryptopals Set 3, Challenge 19: Break fixed-nonce CTR mode using substitutions
import base64
import os
from pathlib import Path

from cryptopals.aes import aes_ctr
from cryptopals.xor import score_english


def encrypt_messages(plaintexts: list[bytes]) -> list[bytes]:
    # Generate a random AES-128 key.
    key = os.urandom(16)

    # Use the same nonce for every encryption.
    nonce = 0

    # Encrypt each plaintext independently.
    ciphertexts = [aes_ctr(plaintext, key, nonce) for plaintext in plaintexts]

    return ciphertexts


def recover_keystream(ciphertexts: list[bytes]) -> bytes:
    # Find the length of the longest ciphertext.
    max_length = max(len(ciphertext) for ciphertext in ciphertexts)

    # Store the recovered keystream bytes.
    keystream = bytearray()

    # Recover the keystream one byte at a time.
    for position in range(max_length):
        # Collect ciphertext bytes at the current position.
        column = bytes(
            ciphertext[position]
            for ciphertext in ciphertexts
            if len(ciphertext) > position
        )

        best_score = float("-inf")
        best_key_byte = 0

        # Try all 256 possible keystream bytes.
        for candidate in range(256):
            # Decrypt the current column using the candidate byte.
            decrypted_column = bytes(value ^ candidate for value in column)

            # Score the resulting bytes using our existing English scorer.
            score = score_english(decrypted_column)

            if score > best_score:
                best_score = score
                best_key_byte = candidate

        # Store the most likely keystream byte.
        keystream.append(best_key_byte)

    return bytes(keystream)


def decrypt_messages(ciphertexts: list[bytes], keystream: bytes) -> list[bytes]:
    # Decrypt each ciphertext using the recovered keystream.
    plaintexts = []

    for ciphertext in ciphertexts:
        plaintext = bytes(ciphertext[i] ^ keystream[i] for i in range(len(ciphertext)))

        plaintexts.append(plaintext)

    return plaintexts


def main():
    # Read the Base64-encoded strings from the data file.
    with open(
        Path(__file__).resolve().parents[2] / "data/set03/challenge19.txt",
        "r",
    ) as f:
        encoded_lines = [line.strip() for line in f if line.strip()]

    # Decode the Base64 strings.
    plaintexts = [base64.b64decode(line) for line in encoded_lines]

    # Encrypt all messages using the same key and nonce.
    ciphertexts = encrypt_messages(plaintexts)

    print(f"Encrypted messages: {len(ciphertexts)}")

    # Recover the reused keystream.
    keystream = recover_keystream(ciphertexts)

    # Decrypt all ciphertexts.
    recovered_plaintexts = decrypt_messages(ciphertexts, keystream)

    # Display the recovered plaintexts.
    print("\nRecovered plaintexts:")

    for number, plaintext in enumerate(recovered_plaintexts, start=1):
        print(f"{number:02}: {plaintext.decode('ascii', errors='replace')}")


if __name__ == "__main__":
    main()

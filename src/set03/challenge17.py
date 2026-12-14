# Cryptopals Set 3, Challenge 17: The CBC padding oracle
import base64
import os
import random

from cryptopals.aes import aes_cbc_decrypt, aes_cbc_encrypt
from cryptopals.padding import pkcs7_pad, pkcs7_unpad

BLOCK_SIZE = 16

UNKNOWN_STRINGS = (
    b"MDAwMDAwTm93IHRoYXQgdGhlIHBhcnR5IGlzIGp1bXBpbmc=",
    b"MDAwMDAxV2l0aCB0aGUgYmFzcyBraWNrZWQgaW4gYW5kIHRoZSBWZWdhJ3MgYXJlIHB1bXBpbic=",
    b"MDAwMDAyUXVpY2sgdG8gdGhlIHBvaW50LCB0byB0aGUgcG9pbnQsIG5vIGZha2luZw==",
    b"MDAwMDAzQ29va2luZyBNQydzIGxpa2UgYSBwb3VuZCBvZiBiYWNvbg==",
    b"MDAwMDA0QnVybmluZyAnZW0sIGlmIHlvdSBhaW4ndCBxdWljayBhbmQgbmltYmxl",
    b"MDAwMDA1SSBnbyBjcmF6eSB3aGVuIEkgaGVhciBhIGN5bWJhbA==",
    b"MDAwMDA2QW5kIGEgaGlnaCBoYXQgd2l0aCBhIHNvdXBlZCB1cCB0ZW1wbw==",
    b"MDAwMDA3SSdtIG9uIGEgcm9sbCwgaXQncyB0aW1lIHRvIGdvIHNvbG8=",
    b"MDAwMDA4b2xsaW4nIGluIG15IGZpdmUgcG9pbnQgb2g=",
    b"MDAwMDA5aXRoIG15IHJhZy10b3AgZG93biBzbyBteSBoYWlyIGNhbiBibG93",
)


def CBCPaddingOracle():
    # Generate a random AES-128 key.
    key = os.urandom(BLOCK_SIZE)

    def encrypt_random_string() -> tuple[bytes, bytes]:
        # Select and decode a random unknown string.
        plaintext = base64.b64decode(random.choice(UNKNOWN_STRINGS))

        # Generate a random initialization vector.
        iv = os.urandom(BLOCK_SIZE)

        # Apply PKCS#7 padding.
        padded_plaintext = pkcs7_pad(plaintext, BLOCK_SIZE)

        # Encrypt using AES-CBC.
        ciphertext = aes_cbc_encrypt(padded_plaintext, key, iv)

        # Return the ciphertext and initialization vector.
        return ciphertext, iv

    def has_valid_padding(ciphertext: bytes, iv: bytes) -> bool:
        # Reject invalid ciphertext or IV lengths.
        if (
            len(iv) != BLOCK_SIZE
            or len(ciphertext) == 0
            or len(ciphertext) % BLOCK_SIZE != 0
        ):
            return False

        try:
            # Decrypt the ciphertext.
            decrypted_plaintext = aes_cbc_decrypt(ciphertext, key, iv)

            # Check whether PKCS#7 padding is valid.
            pkcs7_unpad(decrypted_plaintext, BLOCK_SIZE)

            return True

        except ValueError:
            return False

    return encrypt_random_string, has_valid_padding


def decrypt_block_with_padding_oracle(
    ciphertext_block: bytes,
    previous_block: bytes,
    padding_oracle,
) -> bytes:
    # Store the intermediate decrypted block.
    intermediate = bytearray(BLOCK_SIZE)

    # Recover the intermediate block one byte at a time.
    for padding_value in range(1, BLOCK_SIZE + 1):
        # Calculate the position of the byte being recovered.
        byte_index = BLOCK_SIZE - padding_value

        # Construct a modified previous ciphertext block.
        modified_previous_block = bytearray(BLOCK_SIZE)

        # Set previously recovered bytes to produce the desired padding.
        for i in range(byte_index + 1, BLOCK_SIZE):
            modified_previous_block[i] = intermediate[i] ^ padding_value

        # Try every possible byte value.
        found = False

        for candidate in range(256):
            modified_previous_block[byte_index] = candidate

            # Ask the padding oracle whether the padding is valid.
            is_valid = padding_oracle(
                ciphertext_block,
                bytes(modified_previous_block),
            )

            if not is_valid:
                continue

            # Confirm that a one-byte padding match is not a false positive.
            if padding_value == 1 and byte_index > 0:
                confirmation_block = bytearray(modified_previous_block)
                confirmation_block[byte_index - 1] ^= 1

                if not padding_oracle(
                    ciphertext_block,
                    bytes(confirmation_block),
                ):
                    continue

            # Recover the intermediate byte.
            intermediate[byte_index] = candidate ^ padding_value
            found = True
            break

        if not found:
            raise ValueError(f"Could not recover byte at position {byte_index}.")

    # XOR the intermediate block with the original previous block.
    plaintext_block = bytes(
        intermediate[i] ^ previous_block[i] for i in range(BLOCK_SIZE)
    )

    return plaintext_block


def decrypt_with_padding_oracle(
    ciphertext: bytes,
    iv: bytes,
    padding_oracle,
) -> bytes:
    # Validate ciphertext and IV lengths.
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV must be exactly 16 bytes.")

    if len(ciphertext) == 0 or len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext must contain complete AES blocks.")

    # Store the recovered plaintext.
    plaintext = bytearray()

    # Initialize the previous block with the IV.
    previous_block = iv

    # Process each ciphertext block.
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        ciphertext_block = ciphertext[i : i + BLOCK_SIZE]

        # Recover the current plaintext block.
        plaintext_block = decrypt_block_with_padding_oracle(
            ciphertext_block,
            previous_block,
            padding_oracle,
        )

        plaintext.extend(plaintext_block)

        # Update the previous block.
        previous_block = ciphertext_block

    # Remove the original PKCS#7 padding.
    return pkcs7_unpad(bytes(plaintext), BLOCK_SIZE)


def main():
    # Initialize the CBC padding oracle.
    encrypt_random_string, padding_oracle = CBCPaddingOracle()

    # Request a randomly selected encrypted string.
    ciphertext, iv = encrypt_random_string()

    print("Ciphertext:", ciphertext.hex())
    print("IV:", iv.hex())

    # Verify that the original ciphertext has valid padding.
    assert padding_oracle(ciphertext, iv)
    print("\nOriginal padding: VALID")

    # Recover the plaintext using only the padding oracle.
    recovered_plaintext = decrypt_with_padding_oracle(
        ciphertext,
        iv,
        padding_oracle,
    )

    # Display the recovered plaintext.
    print("\nRecovered plaintext:")
    print(recovered_plaintext.decode("ascii"))

    # Verify the recovered plaintext against the challenge strings.
    known_plaintexts = {
        base64.b64decode(encoded_string) for encoded_string in UNKNOWN_STRINGS
    }

    assert recovered_plaintext in known_plaintexts

    print("\nCBC padding oracle attack: PASSED")


if __name__ == "__main__":
    main()

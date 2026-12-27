# Cryptopals Set 4, Challenge 25: Break random access read/write AES CTR

import base64
import secrets
from collections.abc import Callable
from pathlib import Path

from cryptopals.aes import aes_ctr, aes_ecb_decrypt, aes_ecb_encrypt


def ctr_keystream_at_offset(
    key: bytes,
    nonce: int,
    offset: int,
    length: int,
) -> bytes:
    # Validate the nonce and requested position.
    if not 0 <= nonce < 2**64:
        raise ValueError("Nonce must be an unsigned 64-bit integer.")

    if offset < 0 or length < 0:
        raise ValueError("Offset and length cannot be negative.")

    if length == 0:
        return b""

    block_size = 16

    # Find the counter block and byte position within that block.
    block_index, block_offset = divmod(offset, block_size)

    # Calculate how many keystream blocks are needed.
    bytes_needed = block_offset + length
    block_count = (bytes_needed + block_size - 1) // block_size

    keystream = bytearray()

    # Match aes_ctr: 8-byte little-endian nonce followed by
    # an 8-byte little-endian counter.
    for counter in range(block_index, block_index + block_count):
        counter_block = nonce.to_bytes(8, byteorder="little") + counter.to_bytes(
            8, byteorder="little"
        )

        keystream.extend(aes_ecb_encrypt(counter_block, key))

    # Skip the bytes preceding the requested offset.
    return bytes(keystream[block_offset : block_offset + length])


def edit(
    ciphertext: bytes,
    key: bytes,
    offset: int,
    newtext: bytes,
    nonce: int = 0,
) -> bytes:
    # Validate the edit range.
    if offset < 0:
        raise ValueError("Offset cannot be negative.")

    if offset + len(newtext) > len(ciphertext):
        raise ValueError("Edit extends beyond the ciphertext.")

    if not newtext:
        return ciphertext

    # Generate only the keystream bytes needed for this edit.
    keystream = ctr_keystream_at_offset(
        key,
        nonce,
        offset,
        len(newtext),
    )

    # Encrypt the replacement plaintext using the corresponding keystream.
    replacement = bytes(
        plaintext_byte ^ keystream_byte
        for plaintext_byte, keystream_byte in zip(newtext, keystream)
    )

    # Replace only the requested ciphertext region.
    return ciphertext[:offset] + replacement + ciphertext[offset + len(newtext) :]


def create_edit_oracle(
    key: bytes,
    nonce: int = 0,
) -> Callable[[bytes, int, bytes], bytes]:
    # Return an edit API that holds the key internally.
    def edit_oracle(
        ciphertext: bytes,
        offset: int,
        newtext: bytes,
    ) -> bytes:
        return edit(ciphertext, key, offset, newtext, nonce)

    return edit_oracle


def recover_plaintext(
    ciphertext: bytes,
    edit_oracle: Callable[[bytes, int, bytes], bytes],
) -> bytes:
    # Ask the edit API to replace the entire plaintext with zero bytes.
    zero_bytes = b"\x00" * len(ciphertext)

    keystream = edit_oracle(ciphertext, 0, zero_bytes)

    # Recover the original plaintext by XORing ciphertext with the keystream.
    return bytes(
        ciphertext_byte ^ keystream_byte
        for ciphertext_byte, keystream_byte in zip(ciphertext, keystream)
    )


def main():
    # Load the AES-ECB ciphertext from the Challenge 25 data file.
    with open(
        Path(__file__).resolve().parents[2] / "data/set04/challenge25.txt",
        "r",
    ) as f:
        encoded_ciphertext = "".join(line.strip() for line in f)

    ecb_ciphertext = base64.b64decode(encoded_ciphertext)

    # Recover the original plaintext using the known ECB key.
    ecb_key = b"YELLOW SUBMARINE"
    plaintext = aes_ecb_decrypt(ecb_ciphertext, ecb_key)

    # Encrypt the plaintext using a random AES key and CTR mode.
    key = secrets.token_bytes(16)
    nonce = 0

    ciphertext = aes_ctr(plaintext, key, nonce)

    # Create the edit API. The attacker receives this without knowing the key.
    edit_oracle = create_edit_oracle(key, nonce)

    # Recover the original plaintext using only the ciphertext and edit API.
    recovered_plaintext = recover_plaintext(ciphertext, edit_oracle)

    print("Cryptopals Set 4, Challenge 25")
    print(f"Original plaintext length:  {len(plaintext)}")
    print(f"Recovered plaintext length: {len(recovered_plaintext)}")
    print(f"Plaintext recovered:        {recovered_plaintext == plaintext}")

    print("\nRecovered plaintext:")
    print(recovered_plaintext.decode("ascii"))


if __name__ == "__main__":
    main()

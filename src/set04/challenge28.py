# Cryptopals Set 4, Challenge 28: Implement a SHA-1 keyed MAC

import secrets

MASK_32 = 0xFFFFFFFF


def left_rotate(value: int, shift: int) -> int:
    # Rotate a 32-bit integer to the left.
    return ((value << shift) | (value >> (32 - shift))) & MASK_32


def sha1(message: bytes) -> bytes:
    # Initialize the five SHA-1 hash values.
    h0 = 0x67452301
    h1 = 0xEFCDAB89
    h2 = 0x98BADCFE
    h3 = 0x10325476
    h4 = 0xC3D2E1F0

    # Calculate the original message length in bits.
    original_bit_length = len(message) * 8

    # Append the SHA-1 padding.
    padded_message = bytearray(message)
    padded_message.append(0x80)

    while len(padded_message) % 64 != 56:
        padded_message.append(0x00)

    # Append the original message length as a 64-bit big-endian integer.
    padded_message.extend(original_bit_length.to_bytes(8, byteorder="big"))

    # Process the message in 512-bit (64-byte) blocks.
    for chunk_start in range(0, len(padded_message), 64):
        chunk = padded_message[chunk_start : chunk_start + 64]

        # Break the current block into sixteen 32-bit big-endian words.
        words = [
            int.from_bytes(chunk[i : i + 4], byteorder="big") for i in range(0, 64, 4)
        ]

        # Extend the sixteen words into eighty words.
        for i in range(16, 80):
            word = words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]

            words.append(left_rotate(word, 1))

        # Initialize the working variables.
        a = h0
        b = h1
        c = h2
        d = h3
        e = h4

        # Perform the eighty SHA-1 rounds.
        for i in range(80):
            if i < 20:
                f = (b & c) | ((~b) & d)
                k = 0x5A827999

            elif i < 40:
                f = b ^ c ^ d
                k = 0x6ED9EBA1

            elif i < 60:
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDC

            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6

            # Calculate the next working value.
            temp = (left_rotate(a, 5) + f + e + k + words[i]) & MASK_32

            # Update the working variables.
            e = d
            d = c
            c = left_rotate(b, 30)
            b = a
            a = temp

        # Add the working variables to the hash values.
        h0 = (h0 + a) & MASK_32
        h1 = (h1 + b) & MASK_32
        h2 = (h2 + c) & MASK_32
        h3 = (h3 + d) & MASK_32
        h4 = (h4 + e) & MASK_32

    # Combine the five 32-bit hash values into a 20-byte digest.
    return b"".join(
        value.to_bytes(4, byteorder="big") for value in (h0, h1, h2, h3, h4)
    )


def sha1_mac(key: bytes, message: bytes) -> bytes:
    # Create a secret-prefix SHA-1 MAC.
    return sha1(key + message)


def verify_sha1_mac(key: bytes, message: bytes, mac: bytes) -> bool:
    # Recalculate the MAC and compare it with the supplied MAC.
    expected_mac = sha1_mac(key, message)

    return secrets.compare_digest(expected_mac, mac)


def main():
    # Generate a random secret key.
    key = secrets.token_bytes(16)

    # Create a message.
    message = b"comment1=cooking%20MCs;userdata=hello"

    # Generate the SHA-1 keyed MAC.
    mac = sha1_mac(key, message)

    # Verify the original message.
    valid_mac = verify_sha1_mac(key, message, mac)

    # Modify the message without changing the MAC.
    tampered_message = message + b";admin=true"

    tampered_mac = verify_sha1_mac(
        key,
        tampered_message,
        mac,
    )

    # Generate a MAC using an incorrect key.
    forged_mac = sha1_mac(b"wrong key", message)

    wrong_key_mac = verify_sha1_mac(
        key,
        message,
        forged_mac,
    )

    print("Cryptopals Set 4, Challenge 28")
    print(f"Message:                  {message}")
    print(f"SHA-1 MAC:                {mac.hex()}")
    print(f"Original message valid:   {valid_mac}")
    print(f"Tampered message valid:   {tampered_mac}")
    print(f"Wrong key MAC valid:      {wrong_key_mac}")


if __name__ == "__main__":
    main()

# Cryptopals Set 4, Challenge 26: CTR bitflipping

import secrets

from cryptopals.aes import aes_ctr

# Fixed prefix and suffix used by the encryption oracle.
PREFIX = b"comment1=cooking%20MCs;userdata="
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"

# The user input we'll use for the bitflipping attack.
ATTACK_INPUT = b":admin<true"

# The desired plaintext after modifying the ciphertext.
TARGET_INPUT = b";admin=true"


def CTROracle():
    # Generate a random AES key and nonce.
    key = secrets.token_bytes(16)
    nonce = secrets.randbits(64)

    def encrypt_userdata(userdata: bytes) -> bytes:
        # Sanitize user input to prevent direct injection.
        userdata = userdata.replace(b";", b"%3B")
        userdata = userdata.replace(b"=", b"%3D")

        # Construct the plaintext.
        plaintext = PREFIX + userdata + SUFFIX

        # Encrypt using AES-CTR.
        return aes_ctr(plaintext, key, nonce)

    def is_admin(ciphertext: bytes) -> bool:
        # Decrypt the ciphertext.
        plaintext = aes_ctr(ciphertext, key, nonce)

        # Check whether the plaintext contains the admin token.
        return b";admin=true;" in plaintext

    return encrypt_userdata, is_admin


def ctr_bitflip_attack(encrypt_userdata) -> bytes:
    # Encrypt the input containing characters we want to modify.
    ciphertext = bytearray(encrypt_userdata(ATTACK_INPUT))

    # Calculate where the user-controlled input begins.
    input_offset = len(PREFIX)

    # Modify ciphertext bytes to change the decrypted plaintext.
    for i in range(len(ATTACK_INPUT)):
        if ATTACK_INPUT[i] != TARGET_INPUT[i]:
            ciphertext[input_offset + i] ^= ATTACK_INPUT[i] ^ TARGET_INPUT[i]

    return bytes(ciphertext)


def main():
    # Create the CTR encryption oracle.
    encrypt_userdata, is_admin = CTROracle()

    # Verify ordinary input does not grant admin access.
    normal_ciphertext = encrypt_userdata(b"hello world")
    normal_result = is_admin(normal_ciphertext)

    # Perform the CTR bitflipping attack.
    attacked_ciphertext = ctr_bitflip_attack(encrypt_userdata)
    attacked_result = is_admin(attacked_ciphertext)

    print("Cryptopals Set 4, Challenge 26")
    print(f"Normal input is admin:  {normal_result}")
    print(f"Attacked input is admin: {attacked_result}")
    print(f"Result: {'PASSED' if attacked_result else 'FAILED'}")


if __name__ == "__main__":
    main()

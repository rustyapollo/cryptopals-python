# Cryptopals Set 2, Challenge 16: CBC bitflipping attacks
import os

from cryptopals.aes import aes_cbc_decrypt, aes_cbc_encrypt
from cryptopals.padding import pkcs7_pad, pkcs7_unpad

BLOCK_SIZE = 16
PREFIX = b"comment1=cooking%20MCs;userdata="
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"
TARGET = b";admin=true;"


def CBCOracle():
    # Generate a random AES-128 key and initialization vector.
    key = os.urandom(16)
    iv = os.urandom(16)

    def encrypt_userdata(userdata: str) -> bytes:
        # Remove characters that could modify the profile structure.
        userdata = userdata.replace(";", "%3B").replace("=", "%3D")

        # Construct the plaintext.
        plaintext = PREFIX + userdata.encode("utf-8") + SUFFIX

        # Apply PKCS#7 padding.
        padded_plaintext = pkcs7_pad(plaintext, BLOCK_SIZE)

        # Encrypt using AES-CBC.
        return aes_cbc_encrypt(padded_plaintext, key, iv)

    def is_admin(ciphertext: bytes) -> bool:
        # Decrypt the ciphertext.
        decrypted_bytes = aes_cbc_decrypt(ciphertext, key, iv)

        try:
            # Remove PKCS#7 padding.
            plaintext = pkcs7_unpad(decrypted_bytes, BLOCK_SIZE)
        except ValueError:
            return False

        # Check whether the plaintext contains the admin string.
        return TARGET in plaintext

    return encrypt_userdata, is_admin


def cbc_bitflipping_attack(encrypt_userdata) -> bytes:
    # Calculate the padding needed to align the target at a block boundary.
    alignment_padding = (BLOCK_SIZE - len(PREFIX) % BLOCK_SIZE) % BLOCK_SIZE

    # Create known placeholder bytes.
    placeholder = b"A" * len(TARGET)

    # Encrypt the placeholder as user input.
    userdata = (b"A" * alignment_padding + placeholder).decode("ascii")
    ciphertext = bytearray(encrypt_userdata(userdata))

    # Calculate the block containing the target.
    target_offset = len(PREFIX) + alignment_padding
    target_block_index = target_offset // BLOCK_SIZE

    # The previous ciphertext block controls the target plaintext block.
    previous_block_start = (target_block_index - 1) * BLOCK_SIZE

    # Flip bits to transform the placeholder into the target string.
    for i in range(len(TARGET)):
        ciphertext[previous_block_start + i] ^= placeholder[i] ^ TARGET[i]

    return bytes(ciphertext)


def main():
    # Initialize the CBC encryption oracle.
    encrypt_userdata, is_admin = CBCOracle()

    # Verify that normal user input cannot create an admin profile.
    normal_ciphertext = encrypt_userdata(";admin=true;")

    print("Normal user input:", is_admin(normal_ciphertext))
    assert not is_admin(normal_ciphertext)

    # Perform the CBC bitflipping attack.
    modified_ciphertext = cbc_bitflipping_attack(encrypt_userdata)

    # Check whether the modified ciphertext produces an admin profile.
    admin_detected = is_admin(modified_ciphertext)

    print("After bitflipping:", admin_detected)

    assert admin_detected

    print("CBC bitflipping attack: PASSED")


if __name__ == "__main__":
    main()

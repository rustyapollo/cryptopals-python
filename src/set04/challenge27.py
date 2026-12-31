# Cryptopals Set 4, Challenge 27: Recover the key from CBC with IV = Key

import secrets

from cryptopals.aes import aes_cbc_decrypt, aes_cbc_encrypt
from cryptopals.padding import pkcs7_pad, pkcs7_unpad

# Reuse the prefix and suffix from Challenge 16.
PREFIX = b"comment1=cooking%20MCs;userdata="
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"

BLOCK_SIZE = 16


class NonASCIIPlaintextError(ValueError):
    def __init__(self, plaintext: bytes):
        self.plaintext = plaintext
        super().__init__(f"Non-ASCII plaintext detected: {plaintext!r}")


def CBCKeyAsIVOracle(key: bytes | None = None):
    # Generate a random AES key unless one is supplied.
    if key is None:
        key = secrets.token_bytes(BLOCK_SIZE)

    if len(key) != BLOCK_SIZE:
        raise ValueError("AES key must be exactly 16 bytes.")

    def encrypt_userdata(userdata: bytes) -> bytes:
        # Sanitize user input to prevent direct injection.
        userdata = userdata.replace(b";", b"%3B")
        userdata = userdata.replace(b"=", b"%3D")

        # Construct and pad the plaintext.
        plaintext = PREFIX + userdata + SUFFIX
        padded_plaintext = pkcs7_pad(plaintext, BLOCK_SIZE)

        # Use the encryption key as the CBC initialization vector.
        return aes_cbc_encrypt(padded_plaintext, key, key)

    def decrypt_userdata(ciphertext: bytes) -> bytes:
        # Decrypt using the key as the initialization vector.
        plaintext = aes_cbc_decrypt(ciphertext, key, key)

        # Check every decrypted byte for high-ASCII values.
        if any(byte > 0x7F for byte in plaintext):
            raise NonASCIIPlaintextError(plaintext)

        # Remove PKCS#7 padding after checking ASCII compliance.
        return pkcs7_unpad(plaintext, BLOCK_SIZE)

    return encrypt_userdata, decrypt_userdata


def modify_ciphertext(ciphertext: bytes) -> bytes:
    # Ensure the ciphertext contains at least three complete blocks.
    if len(ciphertext) < 3 * BLOCK_SIZE:
        raise ValueError("Ciphertext must contain at least three blocks.")

    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext length must be a multiple of 16.")

    # Extract the first ciphertext block.
    c1 = ciphertext[:BLOCK_SIZE]

    # Replace C1, C2, C3 with C1, 0, C1.
    zero_block = b"\x00" * BLOCK_SIZE

    return c1 + zero_block + c1 + ciphertext[3 * BLOCK_SIZE :]


def recover_key_from_error(error: NonASCIIPlaintextError) -> bytes:
    # Extract the first and third decrypted plaintext blocks.
    p1 = error.plaintext[:BLOCK_SIZE]
    p3 = error.plaintext[2 * BLOCK_SIZE : 3 * BLOCK_SIZE]

    if len(p1) != BLOCK_SIZE or len(p3) != BLOCK_SIZE:
        raise ValueError("Error does not contain three complete blocks.")

    # P1' XOR P3' reveals the CBC initialization vector.
    recovered_key = bytes(a ^ b for a, b in zip(p1, p3))

    return recovered_key


def main():
    # Generate the secret AES key.
    key = secrets.token_bytes(BLOCK_SIZE)

    # Create the encryption and decryption oracle.
    encrypt_userdata, decrypt_userdata = CBCKeyAsIVOracle(key)

    # Encrypt a message containing at least three AES blocks.
    plaintext = b"A" * 16
    ciphertext = encrypt_userdata(plaintext)

    # Modify the ciphertext as the attacker.
    modified_ciphertext = modify_ciphertext(ciphertext)

    print("Cryptopals Set 4, Challenge 27")

    # Send the modified ciphertext to the receiver.
    try:
        decrypt_userdata(modified_ciphertext)

        print("Attack failed: No non-ASCII plaintext detected.")

    except NonASCIIPlaintextError as error:
        # Recover the key using the plaintext exposed in the error.
        recovered_key = recover_key_from_error(error)

        print(f"Original key:  {key.hex()}")
        print(f"Recovered key: {recovered_key.hex()}")
        print(f"Result:        {'PASSED' if recovered_key == key else 'FAILED'}")


if __name__ == "__main__":
    main()

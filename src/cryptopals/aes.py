# AES utilities for Cryptopals.
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    plaintext = cipher.decrypt(ciphertext)
    # Remove PKCS#7 padding.
    return unpad(plaintext, AES.block_size)
# AES utilities for Cryptopals.
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


def aes_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    ciphertext = cipher.encrypt(plaintext)
    return ciphertext


def aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    plaintext = cipher.decrypt(ciphertext)
    # Remove PKCS#7 padding.
    return unpad(plaintext, AES.block_size)


def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    # AES uses a 16-byte block size.
    block_size = AES.block_size

    # Validate the initialization vector.
    if len(iv) != block_size:
        raise ValueError("IV must be exactly 16 bytes.")

    # CBC encryption requires plaintext to be block-aligned.
    if len(plaintext) % block_size != 0:
        raise ValueError("Plaintext length must be a multiple of 16 bytes.")

    # Create an AES cipher using ECB as the underlying block cipher.
    cipher = AES.new(key, AES.MODE_ECB)

    # Initialize the previous ciphertext block with the IV.
    previous_block = iv

    # Store the encrypted blocks.
    ciphertext = bytearray()

    # Process plaintext one block at a time.
    for i in range(0, len(plaintext), block_size):
        plaintext_block = plaintext[i : i + block_size]

        # XOR the plaintext block with the previous ciphertext block.
        xor_block = bytes(a ^ b for a, b in zip(plaintext_block, previous_block))

        # Encrypt the XOR result.
        encrypted_block = cipher.encrypt(xor_block)

        # Append the encrypted block to the ciphertext.
        ciphertext.extend(encrypted_block)

        # Use this ciphertext block for the next iteration.
        previous_block = encrypted_block

    return bytes(ciphertext)


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    # AES uses a 16-byte block size.
    block_size = AES.block_size

    # Validate the initialization vector.
    if len(iv) != block_size:
        raise ValueError("IV must be exactly 16 bytes.")

    # CBC decryption requires ciphertext to be block-aligned.
    if len(ciphertext) == 0 or len(ciphertext) % block_size != 0:
        raise ValueError("Ciphertext length must be a nonzero multiple of 16 bytes.")

    # Create an AES cipher using ECB as the underlying block cipher.
    cipher = AES.new(key, AES.MODE_ECB)

    # Initialize the previous ciphertext block with the IV.
    previous_block = iv

    # Store the decrypted blocks.
    plaintext = bytearray()

    # Process ciphertext one block at a time.
    for i in range(0, len(ciphertext), block_size):
        ciphertext_block = ciphertext[i : i + block_size]

        # Decrypt the current ciphertext block.
        decrypted_block = cipher.decrypt(ciphertext_block)

        # XOR the decrypted block with the previous ciphertext block.
        plaintext_block = bytes(a ^ b for a, b in zip(decrypted_block, previous_block))

        # Append the plaintext block.
        plaintext.extend(plaintext_block)

        # Use the current ciphertext block for the next iteration.
        previous_block = ciphertext_block

    return bytes(plaintext)


def count_aes_ecb_repetitions(ciphertext: bytes) -> int:
    # Split ciphertext into 16-byte blocks.
    blocks = [
        ciphertext[i : i + AES.block_size]
        for i in range(0, len(ciphertext), AES.block_size)
    ]

    # Count the number of repeated blocks.
    return len(blocks) - len(set(blocks))


def aes_ctr(data: bytes, key: bytes, nonce: int) -> bytes:
    # AES uses a 16-byte block size.
    block_size = AES.block_size

    # Validate the nonce.
    if not 0 <= nonce < 2**64:
        raise ValueError("Nonce must be an unsigned 64-bit integer.")

    # Convert the nonce to 8 bytes using little-endian byte order.
    nonce_bytes = nonce.to_bytes(8, byteorder="little")

    # Store the output.
    result = bytearray()

    # Process the data one block at a time.
    for counter, offset in enumerate(range(0, len(data), block_size)):
        # Convert the counter to 8 bytes using little-endian byte order.
        counter_bytes = counter.to_bytes(8, byteorder="little")

        # Construct the 16-byte counter block.
        counter_block = nonce_bytes + counter_bytes

        # Encrypt the counter block using AES-ECB to generate the keystream.
        keystream = aes_ecb_encrypt(counter_block, key)

        # Extract the current data block.
        data_block = data[offset : offset + block_size]

        # XOR the data block with the keystream.
        result.extend(a ^ b for a, b in zip(data_block, keystream))

    return bytes(result)

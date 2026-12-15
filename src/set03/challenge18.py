# Cryptopals Set 3, Challenge 18: Implement CTR mode
import base64

from cryptopals.aes import aes_ctr


def main():
    # Store the Base64-encoded ciphertext.
    encoded_ciphertext = (
        b"L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ=="
    )

    # Decode the ciphertext from Base64.
    ciphertext = base64.b64decode(encoded_ciphertext)

    # Define the AES key and nonce.
    key = b"YELLOW SUBMARINE"
    nonce = 0

    # Decrypt using AES-CTR.
    plaintext = aes_ctr(ciphertext, key, nonce)

    # Display the recovered plaintext.
    print("Decrypted plaintext:")
    print(plaintext.decode("ascii"))

    # Verify the encryption and decryption are reversible.
    encrypted_again = aes_ctr(plaintext, key, nonce)
    assert encrypted_again == ciphertext

    print("\nAES-CTR round-trip test: PASSED")


if __name__ == "__main__":
    main()

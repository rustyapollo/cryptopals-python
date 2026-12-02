# Cryptopals Set 1, Challenge 7: AES in ECB mode
from base64 import b64decode
from pathlib import Path
from cryptopals.aes import aes_ecb_decrypt

def main():
    # Run Set 1, Challenge 7.
    with open(Path(__file__).resolve().parents[2] / "data/set01/challenge7.txt", "r") as f:
            encoded_ciphertext = "".join(line.strip() for line in f.readlines())
    # Decode the ciphertext from Base64
    decoded_ciphertext = b64decode(encoded_ciphertext)
    # Decode the ciphertext with the supplied key (as a bytes literal)
    key = b"YELLOW SUBMARINE"
    plaintext = aes_ecb_decrypt(decoded_ciphertext, key)
    print("Cryptopals Set 1, Challenge 7")
    print(f"Key:       {key.decode('ascii')}")
    print(f"Plaintext:\n{plaintext.decode('ascii')}")


if __name__ == "__main__":
    main()

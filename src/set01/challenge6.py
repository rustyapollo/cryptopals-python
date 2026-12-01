# Cryptopals Set 1, Challenge 6: Break repeating-key XOR

import base64
from pathlib import Path
from typing import Any, cast

from cryptopals.xor import break_repeating_key_xor, hamming_distance, repeating_xor

def main():
    # Run Set 1, Challenge 6.
    # First check that the hamming distance function works properly
    assert hamming_distance(b'this is a test', b'wokka wokka!!!') == 37
    # Import the file containing the hex-encoded strings.
    with open(Path(__file__).resolve().parents[2] / "data/set01/challenge6.txt", "r") as f:
        encoded_ciphertext = "".join(line.strip() for line in f.readlines())
    # Decode the ciphertext from Base64.
    ciphertext = base64.b64decode(encoded_ciphertext)

    # Break the repeating-key XOR encryption.
    key, plaintext = break_repeating_key_xor(ciphertext)

    # Display the results.
    print("Cryptopals Set 1, Challenge 6")
    print(f"Key:       {key.decode('ascii')}")
    print(f"Plaintext:\n{plaintext.decode('ascii')}")
if __name__ == "__main__":
    main()
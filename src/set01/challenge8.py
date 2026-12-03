# Cryptopals Set 1, Challenge 8: Detect AES in ECB mode

from pathlib import Path
from unittest import result

def count_aes_ecb_repetitions(ciphertext):
    # Count the number of repeated 16-byte blocks in the ciphertext.
    block_size = 16  # AES block size in bytes
    blocks = [ciphertext[i:i + block_size] for i in range(0, len(ciphertext), block_size)]
    unique_blocks = set(blocks)
    repetitions = len(blocks) - len(unique_blocks)
    return repetitions

def detect_ecb_encrypted_ciphertext(ciphertexts):
    # Detect which ciphertext is likely encrypted with AES in ECB mode.
    best_score = -1
    best_ciphertext = None  
    # For each ciphertext
    for i in range(len(ciphertexts)):
        # Count the block repetitions
        repetitions = count_aes_ecb_repetitions(ciphertexts[i])
        # Keep the ciphertext with most repetitions
        if repetitions > best_score:
            best_score = repetitions
            best_ciphertext = ciphertexts[i]
    # Return the ciphertext with most repetitions
    return best_ciphertext


def main():
    # Run Set 1, Challenge 8.

    # Read the file containing the hex-encoded ciphertexts.
    with open(Path(__file__).resolve().parents[2] / "data/set01/challenge8.txt", "r") as f:
        hex_encoded_ciphertexts = [line.strip() for line in f.readlines() if line.strip()]

    # Convert the hex-encoded ciphertexts into raw bytes.
    ciphertexts = [
        bytes.fromhex(ciphertext)
        for ciphertext in hex_encoded_ciphertexts
    ]

    # Detect the ciphertext most likely encrypted using AES-ECB.
    best_ciphertext = detect_ecb_encrypted_ciphertext(ciphertexts)
    
    if best_ciphertext is None:
        raise ValueError("No ciphertexts found")

    # Identify the original line number.
    line_number = ciphertexts.index(best_ciphertext) + 1

    # Count the repeated blocks.
    repetitions = count_aes_ecb_repetitions(best_ciphertext)

    # Display the results.
    print("Cryptopals Set 1, Challenge 8")
    print(f"Line:        {line_number}")
    print(f"Repetitions: {repetitions}")
    print(f"Ciphertext:  {best_ciphertext.hex()}")



if __name__ == "__main__":
    main()

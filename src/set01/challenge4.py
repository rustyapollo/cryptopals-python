
# Cryptopals Set 1, Challenge 4: Detect single-character XOR

from cryptopals.xor import single_byte_xor, score_english
from pathlib import Path

def main():
    # Run Set 1, Challenge 4.
    candidate_plaintexts = []
    # Import the file containing the hex-encoded strings.
    with open(Path(__file__).resolve().parents[2] / "data/set01/challenge4.txt", "r") as f:
        hex_encoded_strings = [line.strip() for line in f.readlines()]
    # Iterate and try to decrypt each string using single-byte XOR.
    for string in hex_encoded_strings:
        # Ensures that the first candidate is selected even if all scores happen to be zero or negative.
        best_score = float("-inf")
        best_key = None
        best_plaintext = None

        # Try every possible single-byte key.
        for key in range(256):
            plaintext = single_byte_xor(string, key)

            # Score the decrypted candidate.
            score = score_english(plaintext)

            # Keep the highest-scoring candidate.
            if score > best_score:
                best_score = score
                best_key = key
                best_plaintext = plaintext

        # Store the best candidate for this string.
        candidate_plaintexts.append((best_score, best_key, best_plaintext))
    # Print the best candidate across all strings.
    best_candidate = max(candidate_plaintexts, key=lambda x: x[0])
    best_score, best_key, best_plaintext = best_candidate
    print("Cryptopals Set 1, Challenge 4")
    print(f"Key:       {best_key}")
    assert best_plaintext is not None
    assert best_plaintext.decode('ascii') == "Now that the party is jumping\n"
    print(f"Plaintext: {best_plaintext.decode('ascii')}")
    print(f"Score:     {best_score}")


if __name__ == "__main__":
    main()
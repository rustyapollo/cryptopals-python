
# Cryptopals Set 1, Challenge 3: Single-byte XOR cipher

from cryptopals.xor import single_byte_xor, score_english

def main():
    # Run Set 1, Challenge 3.
    hex_encoded_string = ("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736")
    best_score = 0.0
    best_key = None
    best_plaintext = None

    # Try every possible single-byte key.
    for key in range(256):
        plaintext = single_byte_xor(hex_encoded_string, key)

        # Score the decrypted candidate.
        score = score_english(plaintext)

        # Keep the highest-scoring candidate.
        if score > best_score:
            best_score = score
            best_key = key
            best_plaintext = plaintext

    # Display the best candidate.
    print("Cryptopals Set 1, Challenge 3")
    print(f"Key:       {best_key}")
    assert best_plaintext is not None
    print(f"Plaintext: {best_plaintext.decode('ascii')}")
    print(f"Score:     {best_score}")


if __name__ == "__main__":
    main()


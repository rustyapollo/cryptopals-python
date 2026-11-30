
# Cryptopals Set 1, Challenge 5: Repeating-key XOR cipher

from cryptopals.xor import repeating_xor

def main():
    # Run Set 1, Challenge 5.
    plaintext = (
    "Burning 'em, if you ain't quick and nimble\n"
    "I go crazy when I hear a cymbal"
    )
    key = "ICE"
    xored_hex = repeating_xor(plaintext, key)
    # Display the best candidate.
    print("Cryptopals Set 1, Challenge 5")
    print(f"Key:       {key}")
    print(f"Plaintext: {plaintext}")
    print(f"Xored (hex): {xored_hex}")

if __name__ == "__main__":
    main()


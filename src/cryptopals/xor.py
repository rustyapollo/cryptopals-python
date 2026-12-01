# XOR utilities for Cryptopals.

# English character frequencies from Alice's Adventures in Wonderland.
# Source: UNC Greensboro, Table 8.36.
# https://math-sites.uncg.edu/sites/pauli/112/HTML/secfrequency.html


CHARACTER_FREQ = {
    " ": 0.2022, "a": 0.0651, "b": 0.0109, "c": 0.0178, "d": 0.0365,
    "e": 0.1005, "f": 0.0148, "g": 0.0187, "h": 0.0546, "i": 0.0557,
    "j": 0.0011, "k": 0.0086, "l": 0.0349, "m": 0.0156, "n": 0.0520,
    "o": 0.0603, "p": 0.0113, "q": 0.0015, "r": 0.0403, "s": 0.0481,
    "t": 0.0792, "u": 0.0257, "v": 0.0063, "w": 0.0198, "x": 0.0011,
    "y": 0.0168, "z": 0.0006,
}

# Cryptopals Set 1, Challenge 2: Fixed XOR
def hex_xor(hex_string1: str, hex_string2: str) -> str:
    # Convert hex strings to raw bytes.
    raw_bytes1 = bytes.fromhex(hex_string1)
    raw_bytes2 = bytes.fromhex(hex_string2)
    # Ensure both buffers have equal length.
    if len(raw_bytes1) != len(raw_bytes2):
        raise ValueError("Input buffers must have equal length")
    # XOR corresponding bytes.
    xor_result = bytes(a ^ b for a, b in zip(raw_bytes1, raw_bytes2))
    # Return the result as hexadecimal.
    return xor_result.hex()

# Cryptopals Set 1, Challenge 3: Single-byte XOR cipher
def single_byte_xor(hex_string: str, key_byte: int) -> bytes:
    # Convert hex string to raw bytes.
    raw_bytes = bytes.fromhex(hex_string)
    # XOR each byte with the single-byte key.
    xor_result = bytes(b ^ key_byte for b in raw_bytes)
    # Return the result as hexadecimal.
    return xor_result

# Cryptopals Set 1, Challenge 4: Detect single-character XOR
def score_english(text: bytes) -> float:
    # Simple scoring function based on character frequency in English text.
    score = 0.0
    for byte in text:
        char = chr(byte).lower()
        if char in CHARACTER_FREQ:
            score += CHARACTER_FREQ[char]
    return score

# Cryptopals Set 1, Challenge 5: Repeating XOR
def repeating_xor(plaintext: str, key:str) -> str:
    # XOR the plaintext with the repeating key.
    # Covert to bytearray for mutability.
    plaintext_bytes = bytearray(plaintext.encode("utf-8"))
    key_bytes = key.encode('utf-8')
    key_length = len(key_bytes)
    for i in range(len(plaintext_bytes)):
        # Modulo operation ensures the key repeats as necessary.
        plaintext_bytes[i] ^= key_bytes[i % key_length]
    return plaintext_bytes.hex()

# Cryptopals Set 1, Challenge 6: Break repeating-key XOR
def hamming_distance(s1, s2):
    # Calculate the Hamming distance between two strings.
    assert len(s1) == len(s2), "Strings must be of equal length"
    # zip() pairs corresponding bytes from both inputs.
    # a ^ b performs bitwise XOR on each pair.
    # bin() converts the XOR result into a binary string.
    # count("1") counts the differing bits in that byte.
    # sum() adds the differing bits across all byte pairs.
    return sum(bin(a ^ b).count("1") for a, b in zip(s1, s2))

def break_repeating_key_xor(ciphertext: bytes) -> tuple[bytes, bytes]:
    # Ensure ciphertext is long enough for four complete blocks at the maximum keysize.
    if len(ciphertext) < 160:
        raise ValueError("Ciphertext must contain at least 160 bytes")
    # Break repeating-key XOR by guessing the key size and performing single-byte XOR analysis.
    normalized_distances = {}

    # 1. For each KEYSIZE in the given range (2, 40).
    for keysize in range(2, 41):
        # 2. Take the first four KEYSIZE blocks.
        blocks_to_compare = [
            ciphertext[i:i + keysize]
            for i in range(0, keysize * 4, keysize)
        ]

        # 3. Compare every pair of blocks and calculate normalized Hamming distances.
        distances = []

        for i in range(len(blocks_to_compare)):
            for j in range(i + 1, len(blocks_to_compare)):
                block1 = blocks_to_compare[i]
                block2 = blocks_to_compare[j]

                distance = hamming_distance(block1, block2)
                normalized_distance = distance / keysize
                distances.append(normalized_distance)

        # 4. Calculate the average normalized distance.
        normalized_distances[keysize] = sum(distances) / len(distances)

    # 5. The KEYSIZE with the smallest normalized distance is probably the key.
    probable_keysize = min(
        normalized_distances,
        key=lambda key: normalized_distances[key]
    )

    # 6. Break the ciphertext into blocks of KEYSIZE length.
    blocks = []
    for i in range(0, len(ciphertext), probable_keysize):
        blocks.append(ciphertext[i:i + probable_keysize])

    # 7. Transpose the blocks.
    transposed_blocks = []
    for i in range(probable_keysize):
        transposed_block = bytearray()

        for block in blocks:
            if i < len(block):
                transposed_block.append(block[i])

        transposed_blocks.append(transposed_block)

    # 8. Solve each transposed block as single-byte XOR.
    key_bytes = bytearray()

    for block in transposed_blocks:
        best_score = float("-inf")
        best_key_byte = None

        for key_byte in range(256):
            decrypted_block = single_byte_xor(block.hex(), key_byte)
            score = score_english(decrypted_block)

            if score > best_score:
                best_score = score
                best_key_byte = key_byte

        if best_key_byte is None:
            raise RuntimeError("Unable to determine XOR key byte")

        key_bytes.append(best_key_byte)
    # 9. Recover the key and decrypt the original ciphertext.
    key = bytes(key_bytes)
    plaintext = bytes(
        byte ^ key[i % len(key)]
        for i, byte in enumerate(ciphertext)
    )
    return key, plaintext

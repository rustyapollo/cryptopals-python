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

def score_english(text: bytes) -> float:
    # Simple scoring function based on character frequency in English text.
    score = 0.0
    for byte in text:
        char = chr(byte).lower()
        if char in CHARACTER_FREQ:
            score += CHARACTER_FREQ[char]
    return score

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
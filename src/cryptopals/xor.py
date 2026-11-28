# XOR utilities for Cryptopals.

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


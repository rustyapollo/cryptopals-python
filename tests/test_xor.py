import pytest

from cryptopals.xor import hex_xor

def assert_hex_xor(hex_input1, hex_input2, expected):
    assert hex_xor(hex_input1, hex_input2) == expected


def test_hex_xor():
    test_cases = [
        # Cryptopals Set 1, Challenge 2: official example
        (
            "1c0111001f010100061a024b53535009181c",
            "686974207468652062756c6c277320657965",
            "746865206b696420646f6e277420706c6179",
        ),

        # Empty buffers
        ("", "", ""),

        # Single-byte XOR
        ("00", "00", "00"),
        ("00", "ff", "ff"),
        ("ff", "ff", "00"),
        ("01", "02", "03"),

        # Identical buffers produce zeroes
        ("123456", "123456", "000000"),

        # XOR with zero preserves original bytes
        ("deadbeef", "00000000", "deadbeef"),

        # XOR with ff inverts every bit
        ("123456", "ffffff", "edcba9"),

        # ASCII text
        ("6869", "0101", "6968"),

        # Longer buffer
        ("deadbeef", "01010101", "dfacbfee"),

        # ASCII text with zero buffer
        ("48656c6c6f", "0000000000", "48656c6c6f"),
    ]

    total = len(test_cases)

    for number, (hex_input1, hex_input2, expected) in enumerate(
        test_cases, start=1
    ):
        print(f"\nRunning test {number} of {total}")
        print(f"Input 1: {hex_input1}")
        print(f"Input 2: {hex_input2}")

        result = hex_xor(hex_input1, hex_input2)

        assert result == expected


def test_hex_xor_different_lengths():
    # Different-length inputs should raise ValueError
    import pytest

    with pytest.raises(ValueError):
        hex_xor("01", "0102")

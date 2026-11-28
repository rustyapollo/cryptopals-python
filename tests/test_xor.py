
import pytest

from cryptopals.xor import hex_xor, single_byte_xor, score_english


# --------------------------------------------------
# Test helpers
# --------------------------------------------------

def assert_hex_xor(hex_input1, hex_input2, expected):
    assert hex_xor(hex_input1, hex_input2) == expected


def assert_hex_xor_different_lengths():
    with pytest.raises(ValueError):
        hex_xor("01", "0102")


def assert_single_byte_xor(hex_input, key_byte, expected):
    assert single_byte_xor(hex_input, key_byte) == expected


def assert_score_english_prefers(text1, text2):
    assert score_english(text1) > score_english(text2)


def assert_space_frequency():
    assert score_english(b" ") > score_english(b"z")


# --------------------------------------------------
# Central test runner
# --------------------------------------------------

def test_xor():
    test_cases = [

        # ==========================================
        # Challenge 2: Fixed XOR
        # ==========================================

        (
            "Challenge 2: Official example",
            lambda: assert_hex_xor(
                "1c0111001f010100061a024b53535009181c",
                "686974207468652062756c6c277320657965",
                "746865206b696420646f6e277420706c6179",
            ),
        ),

        ("Challenge 2 - Empty buffers",
         lambda: assert_hex_xor("", "", "")),

        ("Challenge 2 - Zero XOR zero",
         lambda: assert_hex_xor("00", "00", "00")),

        ("Challenge 2 - Zero XOR ff",
         lambda: assert_hex_xor("00", "ff", "ff")),

        ("Challenge 2 - ff XOR ff",
         lambda: assert_hex_xor("ff", "ff", "00")),

        ("Challenge 2 - Identical buffers",
         lambda: assert_hex_xor("123456", "123456", "000000")),

        ("Challenge 2 - XOR with zero",
         lambda: assert_hex_xor("deadbeef", "00000000", "deadbeef")),

        ("Challenge 2 - XOR with ff",
         lambda: assert_hex_xor("123456", "ffffff", "edcba9")),

        ("Challenge 2 - ASCII text",
         lambda: assert_hex_xor("6869", "0101", "6968")),

        ("Challenge 2 - Longer buffer",
         lambda: assert_hex_xor("deadbeef", "01010101", "dfacbfee")),

        ("Challenge 2 - ASCII with zero buffer",
         lambda: assert_hex_xor("48656c6c6f", "0000000000", "48656c6c6f")),

        ("Challenge 2 - Different buffer lengths",
         assert_hex_xor_different_lengths),

        # ==========================================
        # Challenge 3: Single-byte XOR
        # ==========================================

        (
            "Challenge 3 - Official example",
            lambda: assert_single_byte_xor(
                "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736",
                88,
                b"Cooking MC's like a pound of bacon",
            ),
        ),

        ("Challenge 3 - Key zero preserves input",
         lambda: assert_single_byte_xor("48656c6c6f", 0, b"Hello")),

        ("Challenge 3 - Single-byte XOR",
         lambda: assert_single_byte_xor("41", 1, b"@")),

        ("Challenge 3 - XOR with ff",
         lambda: assert_single_byte_xor("00", 255, b"\xff")),

        ("Challenge 3 - Empty input",
         lambda: assert_single_byte_xor("", 88, b"")),

        # ==========================================
        # Challenge 3: English scoring
        # ==========================================

        (
            "Challenge 3 - English text scores higher than gibberish",
            lambda: assert_score_english_prefers(
                b"the quick brown fox jumps over the lazy dog",
                b"xqzj vqzj xqzj",
            ),
        ),

        (
            "Challenge 3 - Common letter frequency",
            lambda: assert_score_english_prefers(
                b"eeeeeeee",
                b"zzzzzzzz",
            ),
        ),

        (
            "Challenge 3 - Space frequency",
            assert_space_frequency,
        ),
    ]

    total = len(test_cases)

    for number, (description, test_function) in enumerate(
        test_cases, start=1
    ):
        print(f"\nRunning test {number} of {total}: {description}")
        test_function()


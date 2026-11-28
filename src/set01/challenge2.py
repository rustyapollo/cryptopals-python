
# Cryptopals Set 1, Challenge 2: Fixed XOR

from cryptopals.encoding import hex_to_base64, base64_to_hex
from cryptopals.xor import hex_xor

def main():
    # Run Set 1, Challenge 2.
    hex_input1 = ("1c0111001f010100061a024b53535009181c")
    hex_input2 = ("686974207468652062756c6c277320657965")

    decoded_1 = hex_to_base64(hex_input1)
    decoded_2 = hex_to_base64(hex_input2)

    result = hex_xor(hex_input1, hex_input2)

    print("Cryptopals - Set 1, Challenge 2")
    print(f"Hex input1:  {hex_input1}")
    print(f"Hex input2:  {hex_input2}")
    print(f"Decoded input1:  {decoded_1}")
    print(f"Decoded input2:  {decoded_2}")
    print(f"Hex XOR'd:     {result}")


if __name__ == "__main__":
    main()

# Cryptopals Set 2, Challenge 9: Implement PKCS#7 padding
from cryptopals.padding import pkcs7_pad


def main():
    data = b"YELLOW SUBMARINE"
    block_size = 20
    padded_data = pkcs7_pad(data, block_size)
    print(padded_data)

if __name__ == "__main__":
    main()

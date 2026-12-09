# Cryptopals Set 2, Challenge 13: ECB cut-and-paste
import os

from cryptopals.aes import aes_ecb_decrypt, aes_ecb_encrypt
from cryptopals.padding import pkcs7_pad


class ECBProfileOracle:
    def __init__(self):
        self.key = os.urandom(16)

    def profile_for(self, email: str) -> str:
        # Sanitize the email input by removing '&' and '=' characters.
        sanitized_email = email.replace("&", "").replace("=", "")
        return f"email={sanitized_email}&uid=10&role=user"

    def encrypt_profile(self, email: str) -> bytes:
        profile = self.profile_for(email)
        padded_profile = pkcs7_pad(profile.encode(), 16)
        return aes_ecb_encrypt(padded_profile, self.key)

    def decrypt_profile(self, ciphertext: bytes) -> dict:
        # This function already removes padding, do not call pkcs7_unpad here.
        decrypted_bytes = aes_ecb_decrypt(ciphertext, self.key)
        return parse_kv(decrypted_bytes.decode())


def parse_kv(encoded_profile: str) -> dict:
    # Parse the key-value pairs.
    profile = {}

    for pair in encoded_profile.split("&"):
        key, value = pair.split("=", 1)
        profile[key] = value

    return profile


def ecb_cut_and_paste_attack(oracle: ECBProfileOracle) -> dict:
    # Step 1: Craft an email that places admin at the start of a block.
    block_size = 16
    email_for_admin = "A" * (block_size - len("email=")) + "admin" + "\x0b" * 11
    ciphertext_with_admin = oracle.encrypt_profile(email_for_admin)

    # Step 2: Extract the block containing admin and its padding.
    admin_block = ciphertext_with_admin[block_size : block_size * 2]

    # Step 3: Craft an email that aligns role= at the end of a block.
    normal_email = "B" * 13

    # Step 4: Encrypt the normal profile.
    ciphertext_normal = oracle.encrypt_profile(normal_email)

    # Step 5: Replace the final ciphertext block with the admin block.
    modified_ciphertext = ciphertext_normal[: block_size * 2] + admin_block

    # Step 6: Decrypt the modified ciphertext.
    return oracle.decrypt_profile(modified_ciphertext)


def main():
    # Initialize the encryption oracle.
    oracle = ECBProfileOracle()

    # Generate a normal encrypted profile.
    ciphertext = oracle.encrypt_profile("foo@bar.com")

    # Decrypt and display the normal profile.
    profile = oracle.decrypt_profile(ciphertext)
    print("Normal profile:", profile)

    # Perform the ECB cut-and-paste attack.
    modified_profile = ecb_cut_and_paste_attack(oracle)

    # Display the modified profile.
    print("Modified profile:", modified_profile)

    # Verify that the attack successfully changed the role.
    assert modified_profile["role"] == "admin"

    print("ECB cut-and-paste attack: PASSED")


if __name__ == "__main__":
    main()

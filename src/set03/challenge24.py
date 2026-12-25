# Cryptopals Set 3, Challenge 24: Create the MT19937 stream cipher and break it

import secrets
import string
import time
from datetime import timedelta

from set03.challenge21 import MT19937


def mt19937_keystream(length: int, seed: int) -> bytes:
    # Validate the requested keystream length.
    if length < 0:
        raise ValueError("Keystream length cannot be negative.")

    # MT19937 uses a 32-bit seed.
    if not 0 <= seed < 2**32:
        raise ValueError("Seed must be an unsigned 32-bit integer.")

    mt = MT19937(seed)
    keystream = bytearray()

    # Generate 32-bit outputs until enough keystream bytes are available.
    while len(keystream) < length:
        output = mt.extract_number()
        keystream.extend(output.to_bytes(4, byteorder="little"))

    return bytes(keystream[:length])


def mt19937_stream_cipher(data: bytes, seed: int) -> bytes:
    # The stream cipher uses a 16-bit seed.
    if not 0 <= seed < 2**16:
        raise ValueError("Seed must be an unsigned 16-bit integer.")

    # Generate a keystream with the same length as the input.
    keystream = mt19937_keystream(len(data), seed)

    # XOR the input with the keystream.
    return bytes(a ^ b for a, b in zip(data, keystream))


def recover_mt19937_seed(
    ciphertext: bytes,
    known_plaintext: bytes = b"A" * 14,
) -> int:
    # Make sure the known plaintext is not empty.
    if not known_plaintext:
        raise ValueError("Known plaintext cannot be empty.")

    if len(ciphertext) < len(known_plaintext):
        raise ValueError("Ciphertext is shorter than the known plaintext.")

    # Try every possible 16-bit seed.
    for seed in range(2**16):
        plaintext = mt19937_stream_cipher(ciphertext, seed)

        # The known plaintext is located at the end of the original plaintext.
        if plaintext.endswith(known_plaintext):
            return seed

    raise ValueError("Could not recover the 16-bit seed.")


def generate_password_reset_token(
    length: int = 16,
    current_time: int | None = None,
) -> bytes:
    # Seed MT19937 using the current Unix timestamp.
    if current_time is None:
        current_time = int(time.time())

    return mt19937_keystream(length, current_time)


def is_time_seeded_token(
    token: bytes,
    time_window: timedelta = timedelta(days=1),
    current_time: int | None = None,
) -> bool:
    # Reject empty tokens.
    if not token:
        raise ValueError("Token cannot be empty.")

    # Reject negative search windows.
    if time_window.total_seconds() < 0:
        raise ValueError("Time window cannot be negative.")

    # Use the actual current time unless a simulated time is provided.
    if current_time is None:
        current_time = int(time.time())

    # Calculate the earliest possible timestamp seed.
    earliest_seed = max(
        0,
        current_time - int(time_window.total_seconds()),
    )

    # Search backwards through possible timestamp seeds.
    for seed in range(current_time, earliest_seed - 1, -1):
        candidate_token = mt19937_keystream(len(token), seed)

        if candidate_token == token:
            return True

    return False


def main():
    # Part 1: Encrypt plaintext with a random prefix and recover the seed.

    # Generate a random 16-bit seed.
    seed = secrets.randbelow(2**16)

    # Generate a random prefix of 1 to 64 ASCII characters.
    alphabet = string.ascii_letters + string.digits
    prefix_length = secrets.randbelow(64) + 1

    random_prefix = "".join(
        secrets.choice(alphabet) for _ in range(prefix_length)
    ).encode("ascii")

    # Append the known plaintext to the random prefix.
    known_plaintext = b"A" * 14
    plaintext = random_prefix + known_plaintext

    # Encrypt the plaintext.
    ciphertext = mt19937_stream_cipher(plaintext, seed)

    # Recover the original 16-bit seed.
    recovered_seed = recover_mt19937_seed(ciphertext, known_plaintext)

    print("Cryptopals Set 3, Challenge 24")
    print("\nPart 1: Recover the 16-bit seed")
    print(f"Original seed:  {seed}")
    print(f"Recovered seed: {recovered_seed}")
    print(f"Result:         {'PASSED' if seed == recovered_seed else 'FAILED'}")

    # Part 2: Generate and detect a timestamp-seeded password reset token.

    # Simulate a token generated within the previous five minutes.
    token_seed = int(time.time()) - secrets.randbelow(301)
    token = generate_password_reset_token(
        length=16,
        current_time=token_seed,
    )

    # Check whether the token was generated from a recent timestamp seed.
    token_detected = is_time_seeded_token(
        token,
        time_window=timedelta(minutes=5),
    )

    print("\nPart 2: Detect a timestamp-seeded password reset token")
    print(f"Token:    {token.hex()}")
    print(f"Detected: {token_detected}")
    print(f"Result:   {'PASSED' if token_detected else 'FAILED'}")


if __name__ == "__main__":
    main()

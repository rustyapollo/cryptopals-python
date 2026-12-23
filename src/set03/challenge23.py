# Cryptopals Set 3, Challenge 23: Clone an MT19937 RNG from its output

from set03.challenge21 import MT19937

MASK_32 = 0xFFFFFFFF


def undo_right_shift_xor(value: int, shift: int) -> int:
    # Reverse an operation of the form value ^ (value >> shift).
    result = value

    for _ in range((32 + shift - 1) // shift):
        result = value ^ (result >> shift)

    return result & MASK_32


def undo_left_shift_xor_and(value: int, shift: int, mask: int) -> int:
    # Reverse an operation of the form value ^ ((value << shift) & mask).
    result = value

    for _ in range((32 + shift - 1) // shift):
        result = value ^ ((result << shift) & mask)

    return result & MASK_32


def untemper(value: int) -> int:
    # Reverse the tempering operations in reverse order.
    value = undo_right_shift_xor(value, 18)
    value = undo_left_shift_xor_and(value, 15, 0xEFC60000)
    value = undo_left_shift_xor_and(value, 7, 0x9D2C5680)
    value = undo_right_shift_xor(value, 11)

    return value


def clone_mt19937(outputs: list[int]) -> MT19937:
    # A complete MT19937 state contains exactly 624 words.
    if len(outputs) != MT19937.N:
        raise ValueError("Exactly 624 outputs are required to clone MT19937.")

    # Reverse the tempering of each output to recover the internal state.
    recovered_state = [untemper(output) for output in outputs]

    # Create a new generator and replace its state with the recovered state.
    cloned_mt = MT19937(0)
    cloned_mt.state = recovered_state
    cloned_mt.index = MT19937.N

    return cloned_mt


def main():
    # Create the original generator.
    original_mt = MT19937(5489)

    # Capture 624 consecutive outputs from the original generator.
    outputs = [original_mt.extract_number() for _ in range(MT19937.N)]

    # Clone the generator using the captured outputs.
    cloned_mt = clone_mt19937(outputs)

    # Compare the next 1000 outputs from both generators.
    predictions_match = True

    for _ in range(1000):
        original_output = original_mt.extract_number()
        cloned_output = cloned_mt.extract_number()

        if original_output != cloned_output:
            predictions_match = False
            break

    print("Cryptopals Set 3, Challenge 23")
    print(f"Captured outputs: {len(outputs)}")
    print(f"Predictions match: {predictions_match}")
    print("Result: " + ("PASSED" if predictions_match else "FAILED"))


if __name__ == "__main__":
    main()

import pytest

from set03.challenge21 import MT19937
from set03.challenge23 import clone_mt19937, untemper


def test_challenge23():
    total_tests = 3

    # Test 1: Verify that untemper reverses temper.
    print(f"\nRunning test 1 of {total_tests}: Reverse MT19937 tempering")

    mt = MT19937(5489)

    test_values = [
        0,
        1,
        0x12345678,
        0xFFFFFFFF,
        0x80000000,
        0x7FFFFFFF,
    ]

    for value in test_values:
        tempered = mt.temper(value)
        recovered = untemper(tempered)

        assert recovered == value

    # Test 2: Clone MT19937 and predict future outputs.
    print(f"\nRunning test 2 of {total_tests}: Clone MT19937 and predict outputs")

    original_mt = MT19937(5489)

    outputs = [original_mt.extract_number() for _ in range(MT19937.N)]

    cloned_mt = clone_mt19937(outputs)

    for _ in range(1000):
        assert original_mt.extract_number() == cloned_mt.extract_number()

    # Test 3: Reject an incomplete set of outputs.
    print(f"\nRunning test 3 of {total_tests}: Reject incomplete state")

    with pytest.raises(ValueError):
        clone_mt19937([1, 2, 3])

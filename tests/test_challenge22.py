from datetime import timedelta

import pytest

from set03.challenge21 import MT19937
from set03.challenge22 import crack_mt19937_seed


def test_challenge22():
    test_cases = [
        {
            "name": "Recover seed inside time window",
            "seed": 1005,
            "current_time": 1010,
            "time_window": timedelta(seconds=10),
        },
        {
            "name": "Recover seed at earliest time-window boundary",
            "seed": 1000,
            "current_time": 1010,
            "time_window": timedelta(seconds=10),
        },
        {
            "name": "Recover seed at current-time boundary",
            "seed": 1000,
            "current_time": 1000,
            "time_window": timedelta(seconds=0),
        },
    ]

    total_tests = len(test_cases) + 1

    for i, test_case in enumerate(test_cases, start=1):
        print(f"\nRunning test {i} of {total_tests}: {test_case['name']}")

        mt = MT19937(test_case["seed"])
        observed_output = mt.extract_number()

        cracked_seed = crack_mt19937_seed(
            observed_output,
            test_case["time_window"],
            current_time=test_case["current_time"],
        )

        assert cracked_seed == test_case["seed"]

    # Test that a seed outside the search window raises ValueError.
    print(
        f"\nRunning test {total_tests} of {total_tests}: "
        "Raise ValueError when seed is outside time window"
    )

    mt = MT19937(1000)
    observed_output = mt.extract_number()

    with pytest.raises(ValueError):
        crack_mt19937_seed(
            observed_output,
            timedelta(seconds=10),
            current_time=1011,
        )

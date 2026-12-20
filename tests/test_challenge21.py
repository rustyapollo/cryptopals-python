from set03.challenge21 import MT19937


def test_challenge21():
    test_cases = [
        {
            "name": "MT19937 reference sequence with seed 5489",
            "seed": 5489,
            "expected": [
                3499211612,
                581869302,
                3890346734,
                3586334585,
                545404204,
                4161255391,
                3922919429,
                949333985,
                2715962298,
                1323567403,
            ],
        },
    ]

    total_tests = len(test_cases)

    for i, test_case in enumerate(test_cases, start=1):
        print(f"\nRunning test {i} of {total_tests}: {test_case['name']}")

        mt = MT19937(test_case["seed"])
        actual = [mt.extract_number() for _ in range(10)]

        assert actual == test_case["expected"]

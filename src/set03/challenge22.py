# Cryptopals Set 3, Challenge 22: Crack an MT19937 seed

import secrets
import time
from datetime import timedelta

from set03.challenge21 import MT19937


def crack_mt19937_seed(
    observed_output: int,
    time_window: timedelta,
    current_time: int | None = None,
) -> int:
    # Use the actual current time unless a simulated time is provided.
    if current_time is None:
        current_time = int(time.time())

    # Calculate the earliest possible timestamp seed.
    earliest_seed = current_time - int(time_window.total_seconds())

    # Try every possible timestamp seed in the time window.
    for seed in range(earliest_seed, current_time + 1):
        mt = MT19937(seed)

        if mt.extract_number() == observed_output:
            return seed

    raise ValueError("Seed not found within the specified time window.")


def main():
    # Simulate the first random delay (40 to 1000 seconds).
    start_time = int(time.time())
    first_wait = secrets.randbelow(961) + 40

    # Seed the generator using the simulated current Unix timestamp.
    seed = start_time + first_wait
    mt = MT19937(seed)

    # Simulate the second random delay (40 to 1000 seconds).
    second_wait = secrets.randbelow(961) + 40

    # Simulate the time at which the output is observed.
    observed_time = seed + second_wait
    observed_output = mt.extract_number()

    # Search backwards through the previous 1000 seconds.
    time_window = timedelta(seconds=1000)

    cracked_seed = crack_mt19937_seed(
        observed_output,
        time_window,
        current_time=observed_time,
    )

    print("Cryptopals Set 3, Challenge 22")
    print(f"First simulated wait:  {first_wait} seconds")
    print(f"Second simulated wait: {second_wait} seconds")
    print(f"Original seed:         {seed}")
    print(f"Observed output:       {observed_output}")
    print(f"Cracked seed:          {cracked_seed}")
    print(f"Result:                {'PASSED' if seed == cracked_seed else 'FAILED'}")


if __name__ == "__main__":
    main()

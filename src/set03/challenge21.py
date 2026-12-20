# Cryptopals Set 3, Challenge 21: Implement the MT19937 Mersenne Twister RNG


class MT19937:
    # MT19937 parameters
    W = 32
    N = 624
    M = 397
    R = 31

    A = 0x9908B0DF
    F = 1812433253

    U = 11
    D = 0xFFFFFFFF
    S = 7
    B = 0x9D2C5680
    T = 15
    C = 0xEFC60000
    L = 18

    MASK_32 = 0xFFFFFFFF
    LOWER_MASK = (1 << R) - 1
    UPPER_MASK = MASK_32 & ~LOWER_MASK

    def __init__(self, seed: int):
        # Initialize the 624-word state array.
        self.state = [0] * self.N
        self.index = self.N

        self.state[0] = seed & self.MASK_32

        for i in range(1, self.N):
            previous = self.state[i - 1]

            self.state[i] = (
                self.F * (previous ^ (previous >> (self.W - 2))) + i
            ) & self.MASK_32

    def twist(self):
        # Generate the next 624 values in the state array.
        for i in range(self.N):
            y = (self.state[i] & self.UPPER_MASK) | (
                self.state[(i + 1) % self.N] & self.LOWER_MASK
            )

            self.state[i] = self.state[(i + self.M) % self.N] ^ (y >> 1)

            if y & 1:
                self.state[i] ^= self.A

        self.index = 0

    def temper(self, value: int) -> int:
        # Apply the tempering transformations.
        y = value

        y ^= (y >> self.U) & self.D
        y ^= (y << self.S) & self.B
        y ^= (y << self.T) & self.C
        y ^= y >> self.L

        return y & self.MASK_32

    def extract_number(self) -> int:
        # Generate a new batch of values when the current state is exhausted.
        if self.index >= self.N:
            self.twist()

        value = self.state[self.index]
        self.index += 1

        return self.temper(value)


def main():
    mt = MT19937(5489)

    print("Cryptopals Set 3, Challenge 21")
    print("First 10 outputs with seed 5489:")

    for _ in range(10):
        print(mt.extract_number())


if __name__ == "__main__":
    main()

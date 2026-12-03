/* Fission RE-friction target: recursive functions over the input number.
 *
 * Three recursions (an iteration count, a bit count and Euclid's gcd) must
 * agree on one decimal number. Written for scripts/repipe; not derived from any
 * third-party challenge. */
#include <stdio.h>

static unsigned steps(unsigned n, unsigned depth)
{
    if (n == 1)
        return 0;
    if (depth > 400)
        return 1000;
    return 1 + steps((n & 1) ? 3 * n + 1 : n / 2, depth + 1);
}

static unsigned bits(unsigned n)
{
    return n ? (n & 1) + bits(n >> 1) : 0;
}

static unsigned gcd(unsigned a, unsigned b)
{
    return b ? gcd(b, a % b) : a;
}

int main(int argc, char **argv)
{
    unsigned n = 0;
    if (argc != 2) {
        puts("usage: recursion <number>");
        return 2;
    }
    for (const char *s = argv[1]; *s; s++) {
        if (*s < '0' || *s > '9' || n > 99999) {
            puts("rejected");
            return 1;
        }
        n = n * 10 + (unsigned)(*s - '0');
    }
    if (n > 20 && steps(n, 0) == 111 && bits(n) == 4 && gcd(n, 1071) == 9) {
        puts("fixed point found");
        return 0;
    }
    puts("rejected");
    return 1;
}

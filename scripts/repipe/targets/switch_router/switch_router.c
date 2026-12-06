/* Fission RE-friction target: a command string run through a dense switch.
 *
 * Eight letters, each selecting one of sixteen operations on a 32-bit
 * accumulator (the compiler lowers the switch to a jump table). The accepted
 * string is the one that drives the accumulator to a fixed value. Written for
 * scripts/repipe; not derived from any third-party challenge. */
#include <stdio.h>
#include <string.h>

static unsigned rotl32(unsigned v, unsigned s)
{
    return (v << s) | (v >> (32 - s));
}

static unsigned step(unsigned acc, unsigned pos, int c)
{
    switch (c) {
    case 'a': return acc + 0x11u;
    case 'b': return acc ^ 0x5au;
    case 'c': return acc * 3u;
    case 'd': return rotl32(acc, 3);
    case 'e': return acc - pos;
    case 'f': return acc ^ (acc >> 7);
    case 'g': return acc + pos * 16u;
    case 'h': return ~acc;
    case 'i': return acc + 0x101u;
    case 'j': return acc ^ 0xa5a5u;
    case 'k': return acc * 5u + 1u;
    case 'l': return rotl32(acc, 31);
    case 'm': return acc ^ (pos << 8);
    case 'n': return acc + 0x2000u;
    case 'o': return acc - 0x33u;
    case 'p': return acc ^ 0xffu;
    default: return acc | 0x80000000u;
    }
}

static const unsigned goal =
#include "goal.inc"
;

int main(int argc, char **argv)
{
    unsigned acc = 0x1337u;
    if (argc != 2) {
        puts("usage: switch_router <8 letters>");
        return 2;
    }
    if (strlen(argv[1]) != 8) {
        puts("route refused");
        return 1;
    }
    for (unsigned i = 0; i < 8; i++)
        acc = step(acc, i, (unsigned char)argv[1][i]);
    if (acc == goal) {
        puts("route accepted");
        return 0;
    }
    puts("route refused");
    return 1;
}

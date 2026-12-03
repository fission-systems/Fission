/* Fission RE-friction target: a table of function pointers.
 *
 * Six digits 0-7 each pick a handler from a table of {function, constant}
 * records; the handlers fold an accumulator. The accepted digit string drives
 * it to a fixed value. Written for scripts/repipe; not derived from any
 * third-party challenge. */
#include <stdio.h>
#include <string.h>

typedef unsigned (*op_fn)(unsigned, unsigned);

struct handler {
    op_fn fn;
    unsigned k;
};

static unsigned op_add(unsigned a, unsigned k) { return a + k; }
static unsigned op_sub(unsigned a, unsigned k) { return a - k; }
static unsigned op_xor(unsigned a, unsigned k) { return a ^ k; }
static unsigned op_mul(unsigned a, unsigned k) { return a * k; }
static unsigned op_rol(unsigned a, unsigned k) { return (a << k) | (a >> (32 - k)); }

static const struct handler table[8] = {
    { op_add, 0x1f },   { op_xor, 0xc3 },    { op_mul, 7 },     { op_rol, 5 },
    { op_sub, 0x44 },   { op_xor, 0x9e37 },  { op_add, 0x1234 }, { op_rol, 13 },
};

static const unsigned goal =
#include "goal.inc"
;

int main(int argc, char **argv)
{
    unsigned acc = 0x2a;
    if (argc != 2) {
        puts("usage: dispatch_table <6 digits 0-7>");
        return 2;
    }
    if (strlen(argv[1]) != 6) {
        puts("dispatch refused");
        return 1;
    }
    for (int i = 0; i < 6; i++) {
        unsigned d = (unsigned char)argv[1][i] - '0';
        if (d > 7) {
            puts("dispatch refused");
            return 1;
        }
        acc = table[d].fn(acc, table[d].k);
    }
    if (acc == goal && argv[1][0] != argv[1][5]) {
        puts("dispatch accepted");
        return 0;
    }
    puts("dispatch refused");
    return 1;
}

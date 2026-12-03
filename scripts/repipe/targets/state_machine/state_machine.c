/* Fission RE-friction target: a table-driven state machine with a counter.
 *
 * Letters a-d walk an eight-state machine. The input is accepted when it ends
 * in the accepting state having entered state 3 exactly twice. Written for
 * scripts/repipe; not derived from any third-party challenge. */
#include <stdio.h>
#include <string.h>

static const unsigned char next_state[8][4] = {
#include "table.inc"
};

int main(int argc, char **argv)
{
    unsigned state = 0, visits = 0;
    const char *s;
    if (argc != 2) {
        puts("usage: state_machine <path>");
        return 2;
    }
    s = argv[1];
    if (strlen(s) > 24) {
        puts("door stays shut");
        return 1;
    }
    for (; *s; s++) {
        unsigned sym = (unsigned char)*s - 'a';
        if (sym > 3) {
            puts("door stays shut");
            return 1;
        }
        state = next_state[state][sym];
        if (state == 3)
            visits++;
    }
    if (state == 7 && visits == 2) {
        puts("door opens");
        return 0;
    }
    puts("door stays shut");
    return 1;
}

/* A harder planted-bug fixture for fission-fuzz: one that coverage feedback
 * cannot climb a byte at a time, so it measures the comparison-guided stage
 * apart from havoc.
 *
 * Freestanding, like planted.c (sys.h). Only ever executed inside Fission's
 * emulator, never on the host.
 *
 * `parse` takes a 12-byte header and hides a write to an unmapped address
 * behind three gates:
 *
 *   bytes 0..4   a 32-bit magic, compared as one word: no edge opens for a
 *                partial match, so edge coverage has nothing to climb and a
 *                random guess succeeds with probability 2^-32;
 *   bytes 8..12  a second 32-bit magic, the same way;
 *   bytes 4..8   a checksum of bytes 8.. to the end of the input, compared
 *                as one word. Any mutation of the body breaks it again, and
 *                what the field must hold is computed, not a constant in the
 *                code.
 *
 * Each gate is a distinct return value, so passing one opens an edge.
 * Every value a gate wants is one operand of the comparison that tests it,
 * with the input's own bytes as the other: what an input-to-state stage
 * reads off a recorded comparison.
 *
 * Rebuild with build.sh in this directory.
 */

#include "sys.h"

/* Read at run time, so the compiler cannot see the store is to page zero
 * and turn it into a trap instruction. */
volatile __UINTPTR_TYPE__ fuzz_bad_address = 0x10;

static unsigned int word(const unsigned char *p) {
    unsigned int w;
    __builtin_memcpy(&w, p, sizeof w); /* one 32-bit load, little-endian */
    return w;
}

__attribute__((noinline)) int parse(const unsigned char *buf, size_t len) {
    if (len < 12) return 0;
    if (word(buf) != 0x7f215a46u) return 1;     /* "FZ!\x7f" */
    if (word(buf + 8) != 0x21475542u) return 2; /* "BUG!" */
    unsigned int sum = 0;
    for (size_t i = 8; i < len; i++) sum = sum * 31u + buf[i];
    if (word(buf + 4) != sum) return 3;
    /* The planted bug. */
    *(volatile unsigned int *)fuzz_bad_address = 0xdead;
    return 4;
}

void _start(void) {
    unsigned char buf[64];
    long n = sys_read(0, buf, sizeof buf);
    if (n < 0) n = 0;
    sys_exit(parse(buf, (size_t)n));
}

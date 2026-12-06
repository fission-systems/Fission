/* Fission RE-friction target: a CRC-8 check over "name-hh".
 *
 * The CRC table is generated at run time, not stored. The checksum covers a
 * fixed salt followed by the name. Written for scripts/repipe; not derived from
 * any third-party challenge. */
#include <stdio.h>
#include <string.h>

static unsigned char table[256];

static void init_table(void)
{
    for (unsigned i = 0; i < 256; i++) {
        unsigned c = i;
        for (int b = 0; b < 8; b++)
            c = (c & 0x80) ? ((c << 1) ^ 0x2f) & 0xff : (c << 1) & 0xff;
        table[i] = (unsigned char)c;
    }
}

static unsigned crc8(const char *p, unsigned n, unsigned c)
{
    for (unsigned i = 0; i < n; i++)
        c = table[(c ^ (unsigned char)p[i]) & 0xff];
    return c ^ 0xffu;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return 99;
}

int main(int argc, char **argv)
{
    const char *arg;
    unsigned n, want, got, hi, lo;
    if (argc != 2) {
        puts("usage: crc_gate <name-hh>");
        return 2;
    }
    arg = argv[1];
    n = (unsigned)strlen(arg);
    if (n < 7 || n > 11 || arg[n - 3] != '-') {
        puts("bad format");
        return 1;
    }
    n -= 3;
    for (unsigned i = 0; i < n; i++) {
        if (arg[i] < 'a' || arg[i] > 'z') {
            puts("bad format");
            return 1;
        }
    }
    hi = (unsigned)hex_nibble(arg[n + 1]);
    lo = (unsigned)hex_nibble(arg[n + 2]);
    if (hi > 15 || lo > 15) {
        puts("bad format");
        return 1;
    }
    want = hi * 16 + lo;
    init_table();
    got = crc8("fsn:", 4, 0xff);
    got = crc8(arg, n, got ^ 0xffu);
    if (got == want) {
        puts("checksum ok");
        return 0;
    }
    puts("bad checksum");
    return 1;
}

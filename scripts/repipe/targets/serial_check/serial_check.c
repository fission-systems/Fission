/* Fission RE-friction target: a license-key check.
 *
 * Written for scripts/repipe; build with ../build.sh. The key format and the
 * arithmetic are the puzzle: a tester is told only "find the license check and
 * produce a key it accepts". Not derived from any third-party challenge. */
#include <stdio.h>
#include <string.h>

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int parse_group(const char *p, unsigned *out)
{
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        int n = hex_nibble((unsigned char)p[i]);
        if (n < 0)
            return 0;
        v = (v << 4) | (unsigned)n;
    }
    *out = v;
    return 1;
}

static unsigned rotl16(unsigned v, unsigned s)
{
    v &= 0xffff;
    return ((v << s) | (v >> (16 - s))) & 0xffff;
}

/* FSN-AAAA-BBBB-CCCC, upper-case hex groups. */
static int check_key(const char *key)
{
    unsigned a, b, c;
    if (strlen(key) != 18 || memcmp(key, "FSN-", 4) != 0)
        return 0;
    if (key[8] != '-' || key[13] != '-')
        return 0;
    if (!parse_group(key + 4, &a) || !parse_group(key + 9, &b) ||
        !parse_group(key + 14, &c))
        return 0;
    if (a < 0x1000)
        return 0;
    if (b != (rotl16(a, 5) ^ 0x1f3c))
        return 0;
    if (c != (((a + b) * 7u) & 0xffff))
        return 0;
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        puts("usage: serial_check <key>");
        return 2;
    }
    if (check_key(argv[1])) {
        puts("license accepted");
        return 0;
    }
    puts("invalid license");
    return 1;
}

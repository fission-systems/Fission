/* Fission RE-friction target: a passphrase kept encrypted in .rodata.
 *
 * The plaintext never appears in the image; it is decoded onto the stack with
 * a rolling key at run time and compared byte by byte. A tester is asked to
 * recover the passphrase. Not derived from any third-party challenge. */
#include <stdio.h>
#include <string.h>

static const unsigned char sealed[] = {
#include "sealed.inc"
};

static void unseal(unsigned char *out, unsigned n)
{
    unsigned k = 0xa7;
    for (unsigned i = 0; i < n; i++) {
        out[i] = sealed[i] ^ (unsigned char)k;
        k = (k * 33u + i + 0x11u) & 0xffu;
    }
    out[n] = 0;
}

static int same(const unsigned char *a, const char *b, unsigned n)
{
    unsigned diff = 0;
    for (unsigned i = 0; i < n; i++)
        diff |= a[i] ^ (unsigned char)b[i];
    return diff == 0;
}

int main(int argc, char **argv)
{
    unsigned char plain[64];
    unsigned n = sizeof sealed;
    if (argc != 2) {
        puts("usage: vault <passphrase>");
        return 2;
    }
    if (strlen(argv[1]) != n) {
        puts("access denied");
        return 1;
    }
    unseal(plain, n);
    if (same(plain, argv[1], n)) {
        puts("vault open");
        return 0;
    }
    puts("access denied");
    return 1;
}

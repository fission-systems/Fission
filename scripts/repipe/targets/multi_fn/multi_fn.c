/* Fission RE-friction target: credentials checked through a chain of calls.
 *
 * argv[1] is "user:token". main -> check_credentials -> split / valid_user /
 * parse_hex4 / derive -> hash_user / stretch -> mix -> rotl16. A tester has to
 * follow the calls to learn how a token is derived from a user name. Written
 * for scripts/repipe; not derived from any third-party challenge. */
#include <stdio.h>

static unsigned rotl16(unsigned v, unsigned s)
{
    v &= 0xffff;
    return ((v << s) | (v >> (16 - s))) & 0xffff;
}

static unsigned mix(unsigned h, unsigned round)
{
    return (rotl16(h, round + 2) ^ ((h * 0x0101u) & 0xffff) ^ (0x3a5u * (round + 1))) & 0xffff;
}

static unsigned hash_user(const char *u, unsigned n)
{
    unsigned h = 0x1d2c;
    for (unsigned i = 0; i < n; i++)
        h = (rotl16(h ^ (unsigned char)u[i], 3) + 0x31u * (i + 1)) & 0xffff;
    return h;
}

static unsigned stretch(unsigned h)
{
    for (unsigned r = 0; r < 4; r++)
        h = mix(h, r);
    return h;
}

static unsigned derive(const char *user, unsigned n)
{
    return stretch(hash_user(user, n));
}

static int valid_user(const char *u, unsigned n)
{
    if (n < 3 || n > 8)
        return 0;
    for (unsigned i = 0; i < n; i++)
        if (u[i] < 'a' || u[i] > 'z')
            return 0;
    return 1;
}

static int parse_hex4(const char *s, unsigned *out)
{
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        char c = s[i];
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v |= (unsigned)(c - 'a' + 10);
        else
            return 0;
    }
    if (s[4])
        return 0;
    *out = v;
    return 1;
}

static int split(const char *arg, unsigned *ulen, const char **token)
{
    unsigned i = 0;
    while (arg[i] && arg[i] != ':')
        i++;
    if (!arg[i])
        return 0;
    *ulen = i;
    *token = arg + i + 1;
    return 1;
}

static int check_credentials(const char *arg)
{
    unsigned ulen, token;
    const char *tok;
    if (!split(arg, &ulen, &tok) || !valid_user(arg, ulen) || !parse_hex4(tok, &token))
        return 0;
    return derive(arg, ulen) == token;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        puts("usage: multi_fn <user:token>");
        return 2;
    }
    if (check_credentials(argv[1])) {
        puts("session granted");
        return 0;
    }
    puts("session denied");
    return 1;
}

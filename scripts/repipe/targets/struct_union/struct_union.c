/* Fission RE-friction target: a record overlaid on raw bytes.
 *
 * argv[1] is eight bytes in lower-case hex. They are decoded into a union that
 * is viewed as raw bytes, as a 64-bit word and as a struct; the validators take
 * the struct (and the union) by pointer. Written for scripts/repipe; not
 * derived from any third-party challenge. */
#include <stdio.h>
#include <string.h>

struct record {
    unsigned short id;
    unsigned char flags;
    unsigned char kind;
    unsigned value;
};

union packet {
    unsigned char raw[8];
    unsigned long long word;
    struct record rec;
};

static int unhex8(const char *s, unsigned char *out)
{
    if (strlen(s) != 16)
        return 0;
    for (int i = 0; i < 8; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            char c = s[2 * i + j];
            v <<= 4;
            if (c >= '0' && c <= '9')
                v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f')
                v |= (unsigned)(c - 'a' + 10);
            else
                return 0;
        }
        out[i] = (unsigned char)v;
    }
    return 1;
}

static int validate(const struct record *r)
{
    if (r->kind != 3)
        return 0;
    if ((r->flags & 0x8f) != 0x85)
        return 0;
    if (r->id <= 0x100 || r->id % 7 != 3)
        return 0;
    return r->value == (((unsigned)r->id * 0x9e37u) ^ ((unsigned)r->flags << 16) ^ 0xa5a5a5a5u);
}

static int sealed(const union packet *p)
{
    return (p->word >> 63) != 0;
}

int main(int argc, char **argv)
{
    union packet p;
    if (argc != 2) {
        puts("usage: struct_union <16 hex digits>");
        return 2;
    }
    if (!unhex8(argv[1], p.raw)) {
        puts("packet malformed");
        return 1;
    }
    if (validate(&p.rec) && sealed(&p)) {
        puts("packet valid");
        return 0;
    }
    puts("packet invalid");
    return 1;
}

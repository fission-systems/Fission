/* Fission RE-friction target: a small framed protocol.
 *
 * argv[1] is a frame in hex. The parser validates a header, a length and a
 * checksum, then dispatches on a command byte. A tester is asked to explain the
 * frame format and build a frame that reaches the unlock handler. Not derived
 * from any third-party challenge. */
#include <stdio.h>
#include <string.h>

struct frame {
    unsigned char version;
    unsigned char command;
    unsigned short length;
    const unsigned char *payload;
};

static unsigned char buf[256];

static int unhex(const char *s, unsigned char *out, unsigned cap)
{
    unsigned n = 0;
    while (s[0] && s[1]) {
        unsigned v = 0;
        for (int i = 0; i < 2; i++) {
            char c = s[i];
            v <<= 4;
            if (c >= '0' && c <= '9')
                v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f')
                v |= (unsigned)(c - 'a' + 10);
            else
                return -1;
        }
        if (n == cap)
            return -1;
        out[n++] = (unsigned char)v;
        s += 2;
    }
    return s[0] ? -1 : (int)n;
}

static int parse(const unsigned char *b, int n, struct frame *f)
{
    unsigned char sum = 0;
    if (n < 7 || b[0] != 0xf5 || b[1] != 0x10)
        return 0;
    f->version = b[2];
    f->command = b[3];
    f->length = (unsigned short)(b[4] | (b[5] << 8));
    if (f->version != 2 || f->length != (unsigned)(n - 7))
        return 0;
    f->payload = b + 6;
    for (unsigned i = 0; i < f->length; i++)
        sum = (unsigned char)((sum + f->payload[i]) ^ 0x5c);
    return sum == b[n - 1];
}

static int handle(const struct frame *f)
{
    unsigned token = 0;
    switch (f->command) {
    case 0x01:
        printf("echo %u bytes\n", f->length);
        return 0;
    case 0x02:
        puts("status: idle");
        return 0;
    case 0x03:
        puts("reset");
        return 0;
    case 0x05:
        printf("ping %u\n", f->length ? f->payload[0] : 0);
        return 0;
    case 0x08:
        puts("bye");
        return 0;
    case 0x0b:
        if (f->length != 4)
            break;
        memcpy(&token, f->payload, 4);
        if ((token ^ 0x3c5a9e01u) == 0xfeedc0deu) {
            puts("unlocked");
            return 0;
        }
        break;
    default:
        break;
    }
    puts("rejected");
    return 1;
}

int main(int argc, char **argv)
{
    struct frame f;
    int n;
    if (argc != 2) {
        puts("usage: frame_parser <hex-frame>");
        return 2;
    }
    n = unhex(argv[1], buf, sizeof buf);
    if (n < 0 || !parse(buf, n, &f)) {
        puts("malformed");
        return 1;
    }
    return handle(&f);
}
